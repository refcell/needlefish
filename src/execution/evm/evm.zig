//! The EVM driver: an explicit frame stack (no recursion) that runs messages.
//!
//! The interpreter runs the top frame until it exits. A CALL/CREATE exit pushes a
//! child frame (or resolves immediately: precompile, empty code, failed checks); any
//! other exit pops the frame and delivers its outcome to the parent. All buffers
//! (frames, stacks, memory, code analyses, return data) are allocated in `init`.

const std = @import("std");
const assert = std.debug.assert;
const lazy = @import("../../utilities/lazy_alloc/root.zig");
const KeccakMemo = @import("keccak_memo.zig").KeccakMemo;
const primitives = @import("primitives.zig");
const stack_module = @import("stack.zig");
const memory_module = @import("memory.zig");
const bytecode = @import("bytecode.zig");
const state_module = @import("state.zig");
const env = @import("env.zig");
const gas = @import("gas.zig");
const interpreter = @import("interpreter.zig");
const tco_abi = @import("tco_abi.zig");
const schedule_mod = @import("schedule.zig");
const tco_cold = @import("tco_cold.zig");
const jit = @import("jit/root.zig");
const precompiles = @import("precompiles.zig");
const coverage = @import("coverage.zig");
const crypto = @import("../../common/crypto/root.zig");
const native = @import("native.zig");
const Fork = @import("fork.zig").Fork;
const Address = primitives.Address;
const B256 = primitives.B256;
const State = state_module.State;
const Account = state_module.Account;

pub const Error = state_module.Error || error{CodeArenaFull};

pub const Exit = enum(u8) {
    stop,
    return_,
    self_destruct,
    revert,
    out_of_gas,
    invalid_opcode,
    /// The designated INVALID opcode (0xfe); revm reports it apart (`InvalidFEOpcode`).
    invalid_fe_opcode,
    stack_underflow,
    stack_overflow,
    invalid_jump,
    static_violation,
    return_data_out_of_bounds,
    code_size_limit,
    invalid_code_prefix,
    create_collision,
    precompile_failure,
    /// A precompile ran out of gas (revm `OutOfGas(Precompile)`).
    precompile_out_of_gas,
    /// The caller of an unvalidated RPC call cannot pay its `value` (revm `OutOfFunds`; a
    /// transaction's first frame only, see `TxEnv.disable_fee_charge`).
    out_of_funds,
    /// A deposit rejected before any frame (a system deposit after Regolith, gas below
    /// intrinsic). Never an EVM outcome: only the synthetic top frame a tracer is given.
    deposit_system_tx,
    deposit_intrinsic_gas,
    call,
    create,
    fatal,

    pub fn status(exit: Exit) Status {
        return switch (exit) {
            .stop, .return_, .self_destruct => .success,
            .revert => .revert,
            .call, .create, .fatal => unreachable, // Proof: never a frame outcome.
            else => .halt,
        };
    }
};

pub const Status = enum { success, revert, halt };

pub const CallKind = enum { call, callcode, delegatecall, staticcall };

pub const CallRequest = struct {
    kind: CallKind,
    target: Address,
    /// Account whose code runs (differs from `target` for EIP-7702 delegations).
    code_address: Address,
    value: u256,
    input: []const u8,
    gas_limit: u64,
    return_offset: u64 = 0,
    return_size: u64 = 0,
    /// Accounts the interpreter already loaded for `target` and `code_address` (stable
    /// pointers into the state cache); null makes `start_call` look them up.
    target_account: ?*Account = null,
    caller_account: ?*Account = null,
    code_account: ?*Account = null,
};

pub const CreateRequest = struct {
    is_create2: bool,
    caller: Address,
    value: u256,
    init_code: []const u8,
    salt: u256,
    gas_limit: u64,
};

pub const Pending = union(enum) {
    none,
    call: CallRequest,
    create: CreateRequest,
};

pub const FrameKind = enum { call, create };

pub const Frame = struct {
    analyzed: bytecode.Analyzed,
    /// Original bytecode slice (always valid in both traced and fast tiers).
    raw_code: []const u8 = &.{},
    code_hash: ?B256 = null,
    /// Downward-growing fast stack pointers (`fast_base` is the sentinel word at buf[1024]).
    fast_base: [*]u256 = undefined,
    fast_sp: [*]u256 = undefined,
    /// Active Tier 1 compiled schedule and resume cursor when suspended on CALL/CREATE.
    tco_schedule: ?*const schedule_mod.CompiledSchedule = null,
    tco_cursor: ?[*]const tco_abi.Item = null,
    /// Active Tier 2 native JIT program and resume byte offset when suspended on CALL/CREATE.
    jit_program: ?*const jit.Program = null,
    jit_resume_offset: u64 = 0,
    pc: u32 = 0,
    gas: u64,
    refund: i64 = 0,
    stack: stack_module.Stack,
    memory: memory_module.Memory,
    memory_base: u32,
    input: []const u8,
    address: Address,
    /// Storage owner (`address`), a stable pointer into the state cache.
    account: *Account,
    caller: Address,
    value: u256,
    is_static: bool,
    depth: u16,
    kind: FrameKind,
    checkpoint: state_module.Checkpoint,
    arena_mark: usize,
    /// Set by RETURN/REVERT: output range in this frame's memory.
    output_offset: u64 = 0,
    output_size: u64 = 0,
    /// Set when this frame waits on a child.
    awaiting: FrameKind = .call,
    return_offset: u64 = 0,
    return_size: u64 = 0,
};

/// A top-level message from the transaction layer.
pub const Message = struct {
    kind: FrameKind,
    caller: Address,
    /// Callee (ignored for creates).
    target: Address = primitives.address_zero,
    value: u256 = 0,
    /// Calldata, or init code for creates.
    input: []const u8 = &.{},
    gas_limit: u64,
    is_static: bool = false,
    /// Already-loaded caller/target accounts from transaction setup (stable state pointers).
    caller_account: ?*Account = null,
    target_account: ?*Account = null,
};

pub const Outcome = struct {
    status: Status,
    exit: Exit,
    gas_remaining: u64,
    gas_refund: i64,
    /// Return or revert data; points into the EVM's return buffer.
    output: []const u8,
    created: ?Address = null,
};

const Step = union(enum) { frame, done: Outcome };

/// Call-frame tracing hook (debug_trace* callTracer). Every `enter` is matched by exactly
/// one `exit` carrying that frame's outcome, in stack order (a successful creation's output
/// is the deployed code); `log` fires as each LOG runs (a later revert of the frame is
/// visible from its `exit` status). Null costs one branch per frame.
///
/// `step` and `step_end` (the struct logger) bracket every executed instruction: `step`
/// sees the frame before it runs (`pc`, `gas`, stack, memory current), `step_end` after.
/// With `step` set, frames run in a separately compiled interpreter (`interpreter.run`
/// with `traced`), so untraced execution pays one branch per frame run and nothing per
/// instruction.
pub const Tracer = struct {
    context: *anyopaque,
    enter: *const fn (context: *anyopaque, frame: TraceFrame) void,
    exit: *const fn (context: *anyopaque, outcome: Outcome) void,
    log: *const fn (
        context: *anyopaque,
        address: Address,
        topics: []const primitives.B256,
        data: []const u8,
    ) void,
    step: ?*const fn (context: *anyopaque, frame: *const Frame, evm: *const Evm) void = null,
    step_end: ?*const fn (
        context: *anyopaque,
        frame: *const Frame,
        evm: *const Evm,
        end: StepEnd,
    ) void = null,
};

/// What `Tracer.step_end` learns about the instruction that just ran.
pub const StepEnd = struct {
    /// The exit when the instruction ended the frame's run (a halt, STOP/RETURN/REVERT, or a
    /// CALL/CREATE suspending it); null when execution continues.
    exit: ?Exit,
    /// The opcode's static gas (charged before it runs; an out-of-gas halt may leave the
    /// frame's `gas` wrapped).
    static_cost: u64,
};

pub const StaticWarmCache = struct {
    fork: Fork,
    upgrade: ?@import("op.zig").Upgrade,
    post_quantum_precompiles: bool,
    warm: state_module.StaticWarm,
};

/// 1-entry inline cache for hot leaf STATICCALL targets in Tier 2 JIT.
pub const StaticCalleeCache = struct {
    address: Address,
    account: *Account,
    code_hash: B256,
    code: []const u8,
    fork: Fork,
    program: *const jit.Program,
    tx_id: u32,
    reset_epoch: u64,
    jit_epoch: u64,
};

/// 1-entry inline cache for hot leaf STATICCALL targets in Tier 0 / Tier 1.
pub const StaticScheduleCache = struct {
    address: Address,
    account: *Account,
    code_hash: B256,
    code: []const u8,
    fork: Fork,
    schedule: ?*const schedule_mod.CompiledSchedule,
    tx_id: u32,
    reset_epoch: u64,
};

pub const InlineStaticOutcome = struct {
    exit: ?Exit,
    gas_out: u64,
    success: u64,
};

pub const TraceKind = enum {
    call,
    callcode,
    delegatecall,
    staticcall,
    create,
    create2,
    selfdestruct,
};

pub const TraceFrame = struct {
    kind: TraceKind,
    /// The frame's caller (for SELFDESTRUCT, the destroyed contract).
    from: Address,
    /// Callee, the address being created, or the SELFDESTRUCT beneficiary.
    to: Address,
    value: u256,
    gas: u64,
    input: []const u8,
    /// Call depth of the new frame (0 for the transaction's top frame).
    depth: u16,
    /// A call whose target is a precompile or a native contract.
    precompile: bool = false,
};

pub const Evm = struct {
    config: env.Config,
    state: *State,
    block: env.BlockEnv = .{},
    tx: env.TxContext = .{},
    frames: []Frame,
    frames_len: u32 = 0,
    stacks: [][stack_module.limit + 1]u256,
    schedules: schedule_mod.ScheduleCache,
    jit_cache: jit.JitCache,
    shared_memory: memory_module.SharedMemory,
    arena: bytecode.Arena,
    code_cache: bytecode.AnalysisCache,
    keccak_memo: KeccakMemo,
    return_buffer: []u8,
    precompile_scratch: []u64,
    return_len: u32 = 0,
    pending: Pending = .none,
    fatal_error: ?Error = null,
    tracer: ?*const Tracer = null,
    /// The last fork/upgrade's precompile and native warm set (it depends on nothing else).
    static_warm_cache: ?StaticWarmCache = null,
    /// 1-entry hot leaf STATICCALL target cache (validated against tx_id and code_hash).
    last_static: ?StaticCalleeCache = null,
    /// 1-entry hot leaf STATICCALL schedule cache for Tier 0 / Tier 1.
    last_static_sched: ?StaticScheduleCache = null,

    pub fn init(allocator: std.mem.Allocator, config: env.Config, state: *State) !Evm {
        config.validate();
        const frame_count = @as(usize, config.depth_max) + 1;
        const frames = try allocator.alloc(Frame, frame_count);
        errdefer allocator.free(frames);
        const stacks = try lazy.alloc(allocator, [stack_module.limit + 1]u256, frame_count);
        errdefer lazy.free(allocator, stacks);
        var shared_memory = try memory_module.SharedMemory.init(allocator, config.memory_bytes_max);
        errdefer shared_memory.deinit(allocator);
        var arena = try bytecode.Arena.init(allocator, config.code_arena_bytes);
        errdefer arena.deinit(allocator);
        var code_cache = try bytecode.AnalysisCache.init(
            allocator,
            config.code_cache_bytes,
            config.code_cache_entries,
        );
        errdefer code_cache.deinit(allocator);
        var schedules = try schedule_mod.ScheduleCache.init(
            allocator,
            config.schedule_items_max,
            config.schedule_buckets_max,
            config.schedule_entries_max,
            config.initcode_size_max,
        );
        errdefer schedules.deinit(allocator);
        var jit_cache = try jit.JitCache.init(
            allocator,
            config.jit_cache_capacity,
            config.jit_hot_threshold,
        );
        errdefer jit_cache.deinit();
        var keccak_memo = try KeccakMemo.init(allocator, config.keccak_memo_entries);
        errdefer keccak_memo.deinit(allocator);
        const return_buffer = try lazy.alloc(allocator, u8, config.memory_bytes_max);
        errdefer lazy.free(allocator, return_buffer);
        const scratch_limbs = crypto.modexp.scratch_limbs_needed(config.modexp_modulus_bytes_max);
        const precompile_scratch = try lazy.alloc(allocator, u64, @intCast(scratch_limbs));
        return .{
            .config = config,
            .state = state,
            .frames = frames,
            .stacks = stacks,
            .shared_memory = shared_memory,
            .arena = arena,
            .code_cache = code_cache,
            .schedules = schedules,
            .jit_cache = jit_cache,
            .keccak_memo = keccak_memo,
            .return_buffer = return_buffer,
            .precompile_scratch = precompile_scratch,
        };
    }

    pub fn deinit(evm: *Evm, allocator: std.mem.Allocator) void {
        allocator.free(evm.frames);
        lazy.free(allocator, evm.stacks);
        evm.shared_memory.deinit(allocator);
        evm.arena.deinit(allocator);
        evm.code_cache.deinit(allocator);
        evm.schedules.deinit(allocator);
        evm.jit_cache.deinit();
        evm.keccak_memo.deinit(allocator);
        lazy.free(allocator, evm.return_buffer);
        lazy.free(allocator, evm.precompile_scratch);
        evm.* = undefined;
    }

    pub fn return_data(evm: *const Evm) []const u8 {
        return evm.return_buffer[0..evm.return_len];
    }

    /// Record a fatal (non-consensus) error and stop the interpreter.
    pub fn fail(evm: *Evm, err: Error) Exit {
        evm.fatal_error = err;
        return .fatal;
    }

    /// Run a top-level message to completion.
    pub fn execute(evm: *Evm, fork: Fork, message: Message) Error!Outcome {
        return switch (fork) {
            inline else => |comptime_fork| evm.execute_fork(comptime_fork, message),
        };
    }

    pub fn execute_fork(evm: *Evm, comptime fork: Fork, message: Message) Error!Outcome {
        return evm.execute_fork_ptr(fork, &message);
    }

    pub fn execute_fork_ptr(evm: *Evm, comptime fork: Fork, message: *const Message) Error!Outcome {
        assert(evm.frames_len == 0);
        evm.return_len = 0;
        evm.fatal_error = null;
        // No frame is live, so the cache's analyses can be dropped once it has filled.
        if (evm.code_cache.full or evm.schedules.full) evm.reset_full_caches();
        errdefer {
            evm.frames_len = 0;
            evm.arena.release(0);
        }
        var step: Step = if (message.kind == .call)
            try evm.start_top_call(fork, message)
        else
            try evm.start_top_create(fork, message);
        while (true) {
            switch (step) {
                .done => |outcome| {
                    if (evm.tracer) |tracer| try evm.trace_exit(tracer, outcome);
                    if (evm.frames_len == 0) return outcome;
                    evm.resume_parent(outcome);
                },
                .frame => {},
            }
            const frame = &evm.frames[evm.frames_len - 1];
            const exit = if (evm.tracer != null and evm.tracer.?.step != null)
                evm.run_stepping(fork, frame)
            else
                evm.run_fast_frame(fork, frame);
            step = switch (exit) {
                .fatal => return evm.fatal_error.?,
                .call => try evm.traced_call(fork, &evm.pending.call, frame, frame.address),
                .create => try evm.traced_create(fork, evm.pending.create, frame),
                else => .{ .done = try evm.finish_frame(fork, exit) },
            };
        }
    }

    noinline fn reset_full_caches(evm: *Evm) void {
        @branchHint(.cold);
        if (evm.code_cache.full) evm.code_cache.reset();
        if (evm.schedules.full) evm.schedules.reset();
    }

    noinline fn run_stepping(evm: *Evm, comptime fork: Fork, frame: *Frame) Exit {
        @branchHint(.cold);
        assert(evm.tracer != null and evm.tracer.?.step != null);
        return interpreter.run(fork, true, evm, frame);
    }

    const ResolvedCode = struct {
        code_account: ?*Account,
        code: ?[]const u8 = null,
    };

    fn resolve_code_target(
        evm: *Evm,
        comptime fork: Fork,
        target: Address,
        target_account: ?*Account,
    ) Error!ResolvedCode {
        if (!fork.at_least(.prague)) {
            return .{ .code_account = target_account };
        }
        const account = target_account orelse try evm.state.load(target);
        const code = try evm.state.code(account);
        if (code.len == bytecode.delegation_len) {
            @branchHint(.unlikely);
            if (bytecode.delegation_target(code)) |delegate| {
                const accessed = try evm.state.access_unseen(delegate);
                return .{ .code_account = accessed.account };
            }
        }
        return .{ .code_account = account, .code = code };
    }

    fn start_top_call(evm: *Evm, comptime fork: Fork, message: *const Message) Error!Step {
        assert(evm.frames_len == 0);
        assert(message.kind == .call);
        const resolved = try evm.resolve_code_target(fork, message.target, message.target_account);
        const kind: CallKind = if (message.is_static) .staticcall else .call;
        if (evm.tracer) |t| evm.trace_top_enter(fork, t, kind, message);
        const checkpoint = evm.state.checkpoint();
        const account = message.target_account orelse try evm.state.load(message.target);
        const from = message.caller_account orelse try evm.state.load(message.caller);
        const is_maybe_builtin = state_module.address_top18_zero(&message.target) or
            evm.block.op != null;
        if (message.value == 0 and from.touched and !is_maybe_builtin and
            account.in_database and (account.info.nonce != 0 or account.info.has_code()))
        {
            if (!account.touched) evm.state.touch_top_callee(account);
        } else if (!try evm.state.transfer(from, account, message.value)) {
            evm.state.revert(checkpoint);
            return failed(message.gas_limit, .revert);
        }
        if (is_maybe_builtin) {
            if (try evm.run_top_builtin(
                fork,
                message,
                kind,
                resolved,
                account,
                from,
                checkpoint,
            )) |step| return step;
        }
        const code_account = resolved.code_account orelse account;
        const code = resolved.code orelse try evm.state.code(code_account);
        const stepping = evm.tracer != null and evm.tracer.?.step != null;
        if (code.len == 0 or (!stepping and code.len == 1 and code[0] == 0x00)) {
            return .{ .done = .{
                .status = .success,
                .exit = .stop,
                .gas_remaining = message.gas_limit,
                .gas_refund = 0,
                .output = &.{},
            } };
        }
        try evm.push_frame(&.{
            .kind = .call,
            .code = code,
            .code_hash = code_account.info.code_hash,
            .gas = message.gas_limit,
            .input = message.input,
            .address = message.target,
            .account = account,
            .caller = message.caller,
            .value = message.value,
            .is_static = message.is_static,
            .depth = 0,
            .checkpoint = checkpoint,
        }, null);
        return .frame;
    }

    noinline fn trace_top_enter(
        evm: *Evm,
        comptime fork: Fork,
        tracer: *const Tracer,
        kind: CallKind,
        message: *const Message,
    ) void {
        @branchHint(.cold);
        evm.trace_call_enter(
            fork,
            tracer,
            kind,
            message.caller,
            message.target,
            message.value,
            message.gas_limit,
            message.input,
            0,
        );
    }

    noinline fn run_top_builtin(
        evm: *Evm,
        comptime fork: Fork,
        message: *const Message,
        kind: CallKind,
        resolved: ResolvedCode,
        account: *Account,
        from: *Account,
        checkpoint: state_module.Checkpoint,
    ) Error!?Step {
        @branchHint(.cold);
        assert(message.kind == .call);
        const code_address = if (resolved.code_account) |ca| ca.address else message.target;
        const req = CallRequest{
            .kind = kind,
            .target = message.target,
            .code_address = code_address,
            .value = message.value,
            .input = message.input,
            .gas_limit = message.gas_limit,
            .target_account = account,
            .caller_account = from,
            .code_account = resolved.code_account,
        };
        const call = NativeCall{
            .caller = message.caller,
            .value = message.value,
            .is_static = message.is_static,
        };
        return evm.run_builtin_slow(fork, &req, checkpoint, call);
    }

    noinline fn start_top_create(
        evm: *Evm,
        comptime fork: Fork,
        message: *const Message,
    ) Error!Step {
        @branchHint(.cold);
        assert(message.kind == .create);
        return evm.traced_create(fork, .{
            .is_create2 = false,
            .caller = message.caller,
            .value = message.value,
            .init_code = message.input,
            .salt = 0,
            .gas_limit = message.gas_limit,
        }, null);
    }

    /// Run one untraced frame through the adaptive Tier 0 -> Tier 1 -> Tier 2 JIT engine.
    fn run_fast_frame(evm: *Evm, comptime fork: Fork, frame: *Frame) Exit {
        if (frame.jit_resume_offset != 0) {
            return jit.execute_frame(fork, evm, frame, frame.jit_program.?);
        }
        if (frame.tco_cursor) |resume_cursor| {
            frame.tco_cursor = null;
            return evm.run_tier1(fork, frame, frame.tco_schedule.?, resume_cursor);
        }
        if (frame.pc > 0) {
            return evm.run_tier0(fork, frame, frame.code_hash != null);
        }
        const mode = evm.config.tier_mode;
        if (mode == .cold_only or frame.code_hash == null) {
            return evm.run_tier0(fork, frame, false);
        }
        const hash_ptr = &(frame.code_hash.?);
        const jit_allowed = (mode == .adaptive or mode == .jit_eager) and
            frame.gas <= std.math.maxInt(i64) and evm.tracer == null;
        if (jit_allowed) {
            const allow_evict = frame.depth == 0;
            const eager = mode == .jit_eager;
            if (evm.jit_cache.lookup(hash_ptr, fork, frame.raw_code, eager, allow_evict)) |prog| {
                return jit.execute_frame(fork, evm, frame, prog);
            }
        }
        if (evm.schedules.get(hash_ptr, fork)) |sched| {
            return evm.run_tier1(fork, frame, sched, sched.items.ptr);
        }
        return evm.run_tier1_compile_or_tier0(fork, frame, hash_ptr);
    }

    noinline fn run_tier1_compile_or_tier0(
        evm: *Evm,
        comptime fork: Fork,
        frame: *Frame,
        hash: *const B256,
    ) Exit {
        @branchHint(.cold);
        if (evm.schedules.mark_seen_code(hash, frame.raw_code.len)) {
            if (evm.schedules.put(hash, fork, frame.raw_code)) |sched| {
                return evm.run_tier1(fork, frame, sched, sched.items.ptr);
            }
        }
        return evm.run_tier0(fork, frame, true);
    }

    noinline fn run_tier0(evm: *Evm, comptime fork: Fork, frame: *Frame, allow_osr: bool) Exit {
        return switch (tco_cold.run(fork, evm, frame, allow_osr)) {
            .exit => |ex| ex,
            .osr_promote => |target_pc| blk: {
                const hash = frame.code_hash.?;
                const sched = evm.schedules.get(&hash, fork) orelse
                    evm.schedules.put(&hash, fork, frame.raw_code) orelse
                    break :blk switch (tco_cold.run(fork, evm, frame, false)) {
                        .exit => |ex| ex,
                        .osr_promote => unreachable,
                    };
                const cursor = sched.jump_table.find(target_pc) orelse unreachable;
                break :blk evm.run_tier1(fork, frame, sched, cursor);
            },
        };
    }

    noinline fn run_tier1(
        evm: *Evm,
        comptime fork: Fork,
        frame: *Frame,
        sched: *const schedule_mod.CompiledSchedule,
        cursor: [*]const tco_abi.Item,
    ) Exit {
        frame.tco_schedule = sched;
        const jt = &sched.jump_table;
        const has_jt = jt.buckets.len != 0;
        var ctx = tco_abi.ExecCtx{
            .stack_base = frame.fast_base,
            .stack_limit_ptr = frame.fast_base - stack_module.limit,
            .frame = frame,
            .evm = evm,
            .jt_buckets = if (has_jt) jt.buckets.ptr else &tco_abi.JumpTable.empty_bucket,
            .jt_mask = if (has_jt) @intCast(jt.buckets.len - 1) else 0,
            .jt_shift = if (has_jt) jt.shift else 31,
            .code_ptr = frame.raw_code.ptr,
            .code_len = sched.code_len,
            .fork_index = @backingInt(fork),
        };
        const sp = frame.fast_sp;
        if (sp == frame.fast_base) {
            return cursor[0].handler(&ctx, cursor, sp, frame.gas, 0, 0, 0, 0);
        }
        const tos = tco_abi.to_limbs(sp[0]);
        return cursor[0].handler(&ctx, cursor, sp, frame.gas, tos[0], tos[1], tos[2], tos[3]);
    }

    fn lookup_leaf_static_sched(
        evm: *Evm,
        comptime fork: Fork,
        target: Address,
    ) ?StaticScheduleCache {
        const tx_id = evm.state.tx_id;
        const epoch = evm.state.reset_epoch;
        if (evm.last_static_sched) |cached| {
            if (cached.fork == fork and cached.tx_id == tx_id and cached.reset_epoch == epoch and
                state_module.address_eql(&cached.address, &target) and
                cached.account.warm_tx == tx_id and
                state_module.b256_eql(&cached.account.info.code_hash, &cached.code_hash))
            {
                return cached;
            }
        }
        const acc = evm.state.accounts.getPtr(target) orelse return null;
        if (acc.warm_tx != tx_id) return null;
        if ((state_module.address_top18_zero(&target) or evm.block.op != null) and
            !evm.state.is_ordinary(target))
        {
            if (precompiles.lookup_with_features(
                fork,
                evm.op_upgrade(),
                evm.precompile_features(),
                target,
            ) != null or native.lookup(evm.op_upgrade(), target) != null) return null;
        }
        const code = evm.state.code(acc) catch return null;
        if (comptime fork.at_least(.prague)) {
            if (bytecode.delegation_target(code) != null) return null;
        }
        const is_empty = code.len == 0 or (code.len == 1 and code[0] == 0x00);
        const sched: ?*const schedule_mod.CompiledSchedule = if (is_empty) null else blk: {
            const s = evm.schedules.get(&acc.info.code_hash, fork) orelse (if (code.len <= 256)
                evm.schedules.put(&acc.info.code_hash, fork, code)
            else
                null) orelse return null;
            if (!s.is_leaf) return null;
            break :blk s;
        };
        const entry = StaticScheduleCache{
            .address = target,
            .account = acc,
            .code_hash = acc.info.code_hash,
            .code = code,
            .fork = fork,
            .schedule = sched,
            .tx_id = tx_id,
            .reset_epoch = epoch,
        };
        evm.last_static_sched = entry;
        return entry;
    }

    /// Execute a warm leaf STATICCALL inline on Tier 1 without suspending the parent frame.
    pub noinline fn try_inline_staticcall(
        evm: *Evm,
        comptime fork: Fork,
        parent: *Frame,
        sp: [*]u256,
        gas_in: u64,
        gas_req: u256,
    ) ?InlineStaticOutcome {
        if (evm.tracer != null or parent.depth >= evm.config.depth_max) return null;
        const target = state_module.u256_to_address_fast(sp[1]);
        const cached = evm.lookup_leaf_static_sched(fork, target) orelse return null;
        const in_off_w = sp[2];
        const in_size_w = sp[3];
        const out_off_w = sp[4];
        const out_size_w = sp[5];
        if (in_off_w > std.math.maxInt(u32) or in_size_w > std.math.maxInt(u32) or
            out_off_w > std.math.maxInt(u32) or out_size_w > std.math.maxInt(u32)) return null;
        const in_off: u64 = @intCast(in_off_w);
        const in_size: u64 = @intCast(in_size_w);
        const out_off: u64 = @intCast(out_off_w);
        const out_size: u64 = @intCast(out_size_w);
        var g = gas_in;
        if (in_size != 0 and !expand_frame_mem(&parent.memory, &g, in_off + in_size)) {
            return .{ .exit = .out_of_gas, .gas_out = 0, .success = 0 };
        }
        if (out_size != 0 and !expand_frame_mem(&parent.memory, &g, out_off + out_size)) {
            return .{ .exit = .out_of_gas, .gas_out = 0, .success = 0 };
        }
        const sched = cached.schedule orelse {
            evm.return_len = 0;
            return .{ .exit = null, .gas_out = g, .success = 1 };
        };
        return evm.run_inline_static_child(fork, parent, cached, sched, g, gas_req, .{
            .in_off = in_off,
            .in_size = in_size,
            .out_off = out_off,
            .out_size = out_size,
        });
    }

    const InlineStaticArgs = struct { in_off: u64, in_size: u64, out_off: u64, out_size: u64 };

    fn expand_frame_mem(mem: *memory_module.Memory, gas_left: *u64, end: u64) bool {
        if (end <= mem.len) return true;
        const cost = mem.expansion_cost(0, end) orelse return false;
        if (gas_left.* < cost) return false;
        gas_left.* -= cost;
        mem.grow(end);
        return true;
    }

    /// Execute an empty-target DELEGATECALL (cold or warm) inline without suspending the frame.
    pub noinline fn try_inline_empty_delegatecall(
        evm: *Evm,
        parent: *Frame,
        sp: [*]u256,
        gas_in: u64,
    ) ?InlineStaticOutcome {
        if (evm.tracer != null or parent.depth >= evm.config.depth_max) return null;
        const target = state_module.u256_to_address_fast(sp[1]);
        if (evm.state.static_warm.precompiles == 0 or
            evm.state.static_warm.is_builtin_ptr(&target))
        {
            return null;
        }
        const in_off_w = sp[2];
        const in_size_w = sp[3];
        const out_off_w = sp[4];
        const out_size_w = sp[5];
        if ((in_off_w | in_size_w | out_off_w | out_size_w) > std.math.maxInt(u32)) return null;
        const accessed = (evm.state.access_if_no_code(target) catch return null) orelse return null;
        var g = gas_in;
        if (accessed.is_cold) {
            if (g < gas.cold_account_access_extra) {
                return .{ .exit = .out_of_gas, .gas_out = 0, .success = 0 };
            }
            g -= gas.cold_account_access_extra;
        }
        if ((in_size_w | out_size_w) != 0) {
            const in_end = @as(u64, @intCast(in_off_w)) + @as(u64, @intCast(in_size_w));
            const out_end = @as(u64, @intCast(out_off_w)) + @as(u64, @intCast(out_size_w));
            if (in_size_w != 0 and !expand_frame_mem(&parent.memory, &g, in_end)) {
                return .{ .exit = .out_of_gas, .gas_out = 0, .success = 0 };
            }
            if (out_size_w != 0 and !expand_frame_mem(&parent.memory, &g, out_end)) {
                return .{ .exit = .out_of_gas, .gas_out = 0, .success = 0 };
            }
        }
        evm.return_len = 0;
        return .{ .exit = null, .gas_out = g, .success = 1 };
    }

    fn run_inline_static_child(
        evm: *Evm,
        comptime fork: Fork,
        parent: *Frame,
        cached: StaticScheduleCache,
        sched: *const schedule_mod.CompiledSchedule,
        gas_after_mem: u64,
        gas_req: u256,
        args: InlineStaticArgs,
    ) InlineStaticOutcome {
        const cap = gas_after_mem - gas_after_mem / 64;
        const child_gas: u64 = if (gas_req > cap) cap else @intCast(gas_req);
        const parent_rem = gas_after_mem - child_gas;
        const cp = evm.state.checkpoint();
        const child_depth = parent.depth + 1;
        const child_base: u32 = parent.memory_base + @as(u32, @intCast(parent.memory.len));
        const child_mem = evm.shared_memory.frame(child_base);
        const child_frame = &evm.frames[child_depth];
        const child_stack = &evm.stacks[child_depth];
        const c_base: [*]u256 = @ptrCast(&child_stack[stack_module.limit]);
        const child_input: []const u8 = if (args.in_size > 0)
            parent.memory.slice(args.in_off, args.in_size)
        else
            &.{};
        const arena_mark = evm.arena.used;
        child_frame.raw_code = cached.code;
        child_frame.code_hash = cached.code_hash;
        child_frame.fast_base = c_base;
        child_frame.fast_sp = c_base;
        child_frame.tco_schedule = null;
        child_frame.tco_cursor = null;
        child_frame.jit_program = null;
        child_frame.jit_resume_offset = 0;
        child_frame.pc = 0;
        child_frame.gas = child_gas;
        child_frame.refund = 0;
        child_frame.memory = child_mem;
        child_frame.memory_base = child_base;
        child_frame.input = child_input;
        child_frame.address = cached.address;
        child_frame.account = cached.account;
        child_frame.caller = parent.address;
        child_frame.value = 0;
        child_frame.is_static = true;
        child_frame.depth = child_depth;
        child_frame.kind = .call;
        child_frame.checkpoint = cp;
        child_frame.arena_mark = arena_mark;
        evm.return_len = 0;
        const child_exit = evm.run_tier1(fork, child_frame, sched, sched.items.ptr);
        evm.arena.release(arena_mark);
        return evm.finish_inline_static_child(
            parent,
            child_frame,
            cp,
            parent_rem,
            child_exit,
            args,
        );
    }

    fn finish_inline_static_child(
        evm: *Evm,
        parent: *Frame,
        child_frame: *Frame,
        cp: state_module.Checkpoint,
        parent_rem: u64,
        child_exit: Exit,
        args: InlineStaticArgs,
    ) InlineStaticOutcome {
        if (child_exit == .fatal) return .{ .exit = .fatal, .gas_out = 0, .success = 0 };
        const status = child_exit.status();
        if (status != .success) evm.state.revert(cp);
        if (child_exit == .return_ or child_exit == .revert) {
            const out_len = child_frame.output_size;
            if (out_len > 0) {
                const src = child_frame.memory.slice(child_frame.output_offset, out_len);
                @memcpy(evm.return_buffer[0..src.len], src);
                evm.return_len = @intCast(src.len);
                const copy_n = @min(src.len, args.out_size);
                if (copy_n > 0) {
                    const dst = parent.memory.slice(args.out_off, copy_n);
                    @memcpy(dst, evm.return_buffer[0..copy_n]);
                }
            } else {
                evm.return_len = 0;
            }
            return .{
                .exit = null,
                .gas_out = parent_rem + child_frame.gas,
                .success = @intFromBool(status == .success),
            };
        }
        evm.return_len = 0;
        return .{
            .exit = null,
            .gas_out = parent_rem + (if (status == .halt) 0 else child_frame.gas),
            .success = @intFromBool(status == .success),
        };
    }

    noinline fn traced_call(
        evm: *Evm,
        comptime fork: Fork,
        request: *const CallRequest,
        parent: ?*Frame,
        caller_address: Address,
    ) Error!Step {
        if (evm.tracer) |tracer| {
            @branchHint(.cold);
            evm.trace_call_enter(
                fork,
                tracer,
                request.kind,
                caller_address,
                request.target,
                request.value,
                request.gas_limit,
                request.input,
                if (parent) |p| p.depth + 1 else 0,
            );
        }
        return evm.start_call(fork, request, parent, caller_address);
    }

    noinline fn trace_call_enter(
        evm: *Evm,
        comptime fork: Fork,
        tracer: *const Tracer,
        kind: CallKind,
        from: Address,
        to: Address,
        value: u256,
        gas_limit: u64,
        input: []const u8,
        depth: u16,
    ) void {
        @branchHint(.cold);
        tracer.enter(tracer.context, .{
            .kind = switch (kind) {
                inline else => |k| @field(TraceKind, @tagName(k)),
            },
            .from = from,
            .to = to,
            .value = value,
            .gas = gas_limit,
            .input = input,
            .depth = depth,
            .precompile = evm.is_precompile(fork, to),
        });
    }

    /// Reports a frame's outcome to the tracer; a successful creation reports the code it
    /// deposited as its output (geth and revm-inspectors do; the frame itself returns none).
    noinline fn trace_exit(evm: *Evm, tracer: *const Tracer, outcome: Outcome) Error!void {
        @branchHint(.cold);
        var traced = outcome;
        if (outcome.created) |address| {
            assert(outcome.status == .success);
            assert(outcome.output.len == 0);
            traced.output = try evm.state.code(try evm.state.load(address));
        }
        tracer.exit(tracer.context, traced);
    }

    noinline fn traced_create(
        evm: *Evm,
        comptime fork: Fork,
        request: CreateRequest,
        parent: ?*Frame,
    ) Error!Step {
        if (evm.tracer) |tracer| {
            const to = if (request.is_create2)
                create2_address(request.caller, request.salt, request.init_code)
            else
                create_address(request.caller, (try evm.state.load(request.caller)).info.nonce);
            tracer.enter(tracer.context, .{
                .kind = if (request.is_create2) .create2 else .create,
                .from = request.caller,
                .to = to,
                .value = request.value,
                .gas = request.gas_limit,
                .input = request.init_code,
                .depth = if (parent) |p| p.depth + 1 else 0,
            });
        }
        return evm.start_create(fork, request, parent);
    }

    /// Whether a call to `target` runs a precompile or native contract: not when an RPC
    /// state override made the address an ordinary account.
    fn is_precompile(evm: *const Evm, comptime fork: Fork, target: Address) bool {
        if (evm.state.is_ordinary(target)) return false;
        return precompiles.lookup_with_features(
            fork,
            evm.op_upgrade(),
            evm.precompile_features(),
            target,
        ) != null or native.lookup(evm.op_upgrade(), target) != null;
    }

    /// Reports a failed deposit's top-level frame to the tracer, ending with `exit` and all
    /// its gas left: one whose value transfer fails (revm's first frame starts, then ends
    /// with OutOfFunds), or one rejected before any frame (a frame built from the
    /// transaction, as geth and Nethermind report it). `nonce` names a created address.
    pub fn trace_failed_top(
        evm: *Evm,
        comptime fork: Fork,
        message: Message,
        nonce: u64,
        exit: Exit,
    ) void {
        const tracer = evm.tracer orelse return;
        const is_create = message.kind == .create;
        tracer.enter(tracer.context, .{
            .kind = if (is_create) .create else .call,
            .from = message.caller,
            .to = if (is_create) create_address(message.caller, nonce) else message.target,
            .value = message.value,
            .gas = message.gas_limit,
            .input = message.input,
            .depth = 0,
            .precompile = !is_create and evm.is_precompile(fork, message.target),
        });
        tracer.exit(tracer.context, .{
            .status = .halt,
            .exit = exit,
            .gas_remaining = message.gas_limit,
            .gas_refund = 0,
            .output = &.{},
        });
    }

    /// EIP-7702: a top-level call to a delegated EOA runs the delegate's code. The delegate
    /// is loaded and warmed but not stamped as read: Nethermind's prestateTracer looks up
    /// the callee's delegate as it was before the authorizations applied (the collector
    /// lists that one), not the one this resolves to.
    pub fn resolve_code_address(evm: *Evm, comptime fork: Fork, target: Address) Error!Address {
        if (!fork.at_least(.prague)) return target;
        const account = try evm.state.load(target);
        const code = try evm.state.code(account);
        const delegate = bytecode.delegation_target(code) orelse return target;
        _ = try evm.state.access_unseen(delegate);
        return delegate;
    }

    fn resolve_code_address_account(
        evm: *Evm,
        comptime fork: Fork,
        account: *Account,
    ) Error!Address {
        if (!fork.at_least(.prague)) return account.address;
        const code = try evm.state.code(account);
        const delegate = bytecode.delegation_target(code) orelse return account.address;
        _ = try evm.state.access_unseen(delegate);
        return delegate;
    }

    /// OP Stack rules of the current block, or null on Ethereum.
    pub fn op_upgrade(evm: *const Evm) ?@import("op.zig").Upgrade {
        const context = evm.block.op orelse return null;
        return context.upgrade;
    }

    /// Block-level optional precompile feature gates.
    pub fn precompile_features(evm: *const Evm) precompiles.Features {
        return .{ .post_quantum_precompiles = evm.block.post_quantum_precompiles };
    }

    fn failed(gas_remaining: u64, exit: Exit) Step {
        return .{ .done = .{
            .status = exit.status(),
            .exit = exit,
            .gas_remaining = gas_remaining,
            .gas_refund = 0,
            .output = &.{},
        } };
    }

    fn start_call(
        evm: *Evm,
        comptime fork: Fork,
        request: *const CallRequest,
        parent: ?*Frame,
        caller_address: Address,
    ) Error!Step {
        const depth: u16 = if (parent) |p| p.depth + 1 else 0;
        if (parent) |p| {
            p.awaiting = .call;
            p.return_offset = request.return_offset;
            p.return_size = request.return_size;
        }
        if (depth > evm.config.depth_max) return failed(request.gas_limit, .revert);
        const inherits = request.kind == .callcode or request.kind == .delegatecall;
        const address = if (inherits) parent.?.address else request.target;
        const caller = if (request.kind == .delegatecall) parent.?.caller else caller_address;
        const value = if (request.kind == .delegatecall) parent.?.value else request.value;
        const is_static = request.kind == .staticcall or (parent != null and parent.?.is_static);
        const checkpoint = evm.state.checkpoint();
        const account = try evm.call_account(request, parent, address);
        if (request.kind != .delegatecall) {
            const from = try evm.caller_account(request, parent, caller_address);
            if (!try evm.state.transfer(from, account, request.value)) {
                evm.state.revert(checkpoint);
                return failed(request.gas_limit, .revert);
            }
        }
        // EIP-7702: dispatch keys off the called address, never the delegate, so a delegation
        // to a precompile (or native contract) runs that account's empty code, as in revm.
        if (state_module.address_top18_zero(&request.target) or evm.block.op != null) {
            const call = NativeCall{ .caller = caller, .value = value, .is_static = is_static };
            if (try evm.run_builtin_slow(fork, request, checkpoint, call)) |step| return step;
        }
        const code_account = request.code_account orelse
            if (state_module.address_eql(&request.code_address, &address))
                account
            else
                try evm.state.load(request.code_address);
        assert(state_module.address_eql(&code_account.address, &request.code_address));
        const code = try evm.state.code(code_account);
        const stepping = evm.tracer != null and evm.tracer.?.step != null;
        if (code.len == 0 or (!stepping and code.len == 1 and code[0] == 0x00)) {
            return .{ .done = .{
                .status = .success,
                .exit = .stop,
                .gas_remaining = request.gas_limit,
                .gas_refund = 0,
                .output = &.{},
            } };
        }
        try evm.push_frame(&.{
            .kind = .call,
            .code = code,
            .code_hash = code_account.info.code_hash,
            .gas = request.gas_limit,
            .input = request.input,
            .address = address,
            .account = account,
            .caller = caller,
            .value = value,
            .is_static = is_static,
            .depth = depth,
            .checkpoint = checkpoint,
        }, parent);
        return .frame;
    }

    /// Runs the precompile or native contract at the called address, if any: none at an
    /// address an RPC state override made ordinary, whose code runs (geth, Nethermind).
    noinline fn run_builtin_slow(
        evm: *Evm,
        comptime fork: Fork,
        request: *const CallRequest,
        checkpoint: state_module.Checkpoint,
        call: NativeCall,
    ) Error!?Step {
        @branchHint(.cold);
        if (evm.state.is_ordinary(request.target)) return null;
        if (precompiles.lookup_with_features(
            fork,
            evm.op_upgrade(),
            evm.precompile_features(),
            request.target,
        )) |precompile| {
            return evm.run_precompile(precompile, request, checkpoint);
        }
        if (native.lookup(evm.op_upgrade(), request.target)) |contract| {
            return try evm.run_native(contract, request, checkpoint, call);
        }
        return null;
    }

    /// The account whose storage the new frame owns: the parent's for CALLCODE and
    /// DELEGATECALL, the interpreter-loaded target otherwise.
    fn call_account(
        evm: *Evm,
        request: *const CallRequest,
        parent: ?*Frame,
        address: Address,
    ) Error!*Account {
        const same_parent = parent != null and
            state_module.address_eql(&parent.?.address, &address);
        const account = if (same_parent)
            parent.?.account
        else if (request.target_account) |loaded|
            loaded
        else
            try evm.state.load(address);
        assert(state_module.address_eql(&account.address, &address));
        return account;
    }

    /// The caller is normally the parent frame, which already holds a stable pointer to its
    /// account; only top-level calls look it up.
    fn caller_account(
        evm: *Evm,
        request: *const CallRequest,
        parent: ?*Frame,
        caller_address: Address,
    ) Error!*Account {
        if (parent) |frame| {
            if (state_module.address_eql(&frame.address, &caller_address)) {
                assert(state_module.address_eql(&frame.account.address, &caller_address));
                return frame.account;
            }
        }
        if (request.caller_account) |loaded| {
            assert(state_module.address_eql(&loaded.address, &caller_address));
            return loaded;
        }
        return evm.state.load(caller_address);
    }

    fn run_precompile(
        evm: *Evm,
        precompile: precompiles.Precompile,
        request: *const CallRequest,
        checkpoint: state_module.Checkpoint,
    ) Step {
        const result = precompile(request.input, request.gas_limit, .{
            .out = evm.return_buffer,
            .scratch = evm.precompile_scratch,
        });
        coverage.precompile(&request.target, request.input.len, @tagName(result.status));
        if (result.status != .success) {
            evm.state.revert(checkpoint);
            return failed(0, if (result.status == .out_of_gas)
                .precompile_out_of_gas
            else
                .precompile_failure);
        }
        assert(result.gas_used <= request.gas_limit);
        return .{ .done = .{
            .status = .success,
            .exit = .return_,
            .gas_remaining = request.gas_limit - result.gas_used,
            .gas_refund = 0,
            .output = evm.return_buffer[0..result.output_len],
        } };
    }

    const NativeCall = struct { caller: Address, value: u256, is_static: bool };

    /// Base native precompile: runs against the journal; a revert or halt rolls back.
    fn run_native(
        evm: *Evm,
        contract: native.Native,
        request: *const CallRequest,
        checkpoint: state_module.Checkpoint,
        call: NativeCall,
    ) Error!Step {
        var context = native.Context{
            .state = evm.state,
            .upgrade = evm.op_upgrade().?,
            .activation_admin = evm.block.op.?.activation_admin,
            .address = request.code_address,
            .caller = call.caller,
            .origin = evm.tx.origin,
            .value = call.value,
            .is_static = call.is_static,
            .gas_limit = request.gas_limit,
            .chain_id = evm.config.chain_id,
            .timestamp = evm.block.timestamp,
            .out = evm.return_buffer,
        };
        const is_direct = request.kind == .call or request.kind == .staticcall;
        const result = try native.run(contract, &context, request.input, is_direct);
        const status = @tagName(result.status);
        coverage.native(&request.code_address, request.input, status, result.output);
        assert(result.gas_used <= request.gas_limit);
        if (result.status != .success) evm.state.revert(checkpoint);
        const exit: Exit = switch (result.status) {
            .success => .return_,
            .revert => .revert,
            .halt => .out_of_gas,
        };
        return .{ .done = .{
            .status = exit.status(),
            .exit = exit,
            .gas_remaining = request.gas_limit - result.gas_used,
            .gas_refund = result.refund,
            .output = result.output,
        } };
    }

    /// A create that fails before deriving and loading its address (revm: depth, balance,
    /// nonce). Only the prestate tracer learns the address (`State.note_unborn`); the
    /// caller is the running frame's account, already cached, so nothing new is read.
    fn unborn(evm: *Evm, request: CreateRequest) Error!Step {
        const address = if (request.is_create2)
            create2_address(request.caller, request.salt, request.init_code)
        else
            create_address(request.caller, (try evm.state.load(request.caller)).info.nonce);
        evm.state.note_unborn(address);
        return failed(request.gas_limit, .revert);
    }

    fn start_create(
        evm: *Evm,
        comptime fork: Fork,
        request: CreateRequest,
        parent: ?*Frame,
    ) Error!Step {
        const depth: u16 = if (parent) |p| p.depth + 1 else 0;
        if (parent) |p| p.awaiting = .create;
        if (depth > evm.config.depth_max) return evm.unborn(request);
        const caller = try evm.state.load(request.caller);
        if (caller.info.balance < request.value) return evm.unborn(request);
        const nonce_max = caller.info.nonce == std.math.maxInt(u64);
        // An unvalidated RPC call wraps the nonce, and Nethermind then derives the address
        // from the wrapped nonce (`GetRecipient`: zero stays zero).
        const wrap = nonce_max and depth == 0 and evm.tx.wrap_max_nonce;
        if (nonce_max and !wrap) return evm.unborn(request);
        const nonce = if (wrap) 0 else caller.info.nonce;
        try evm.state.set_nonce(caller, if (wrap) 0 else nonce + 1);
        const address = if (request.is_create2)
            create2_address(request.caller, request.salt, request.init_code)
        else
            create_address(request.caller, nonce);
        const access = try evm.state.access(address);
        const checkpoint = evm.state.checkpoint();
        const account = access.account;
        const stored = account.storage_epoch == 0 and account.info.has_storage;
        if (account.info.nonce != 0 or account.info.has_code() or stored) {
            return failed(0, .create_collision);
        }
        try evm.state.create_account(account, fork);
        const moved = try evm.state.transfer(caller, account, request.value);
        assert(moved);
        try evm.push_frame(&.{
            .kind = .create,
            .code = request.init_code,
            .gas = request.gas_limit,
            .input = &.{},
            .address = address,
            .account = account,
            .caller = request.caller,
            .value = request.value,
            .is_static = false,
            .depth = depth,
            .checkpoint = checkpoint,
        }, parent);
        return .frame;
    }

    const FrameSpec = struct {
        kind: FrameKind,
        code: []const u8,
        /// The code's keccak for a call (cached analysis); null for init code.
        code_hash: ?B256 = null,
        gas: u64,
        input: []const u8,
        address: Address,
        account: *Account,
        caller: Address,
        value: u256,
        is_static: bool,
        depth: u16,
        checkpoint: state_module.Checkpoint,
    };

    inline fn push_frame(evm: *Evm, spec: *const FrameSpec, parent: ?*Frame) Error!void {
        const index = evm.frames_len;
        assert(index < evm.frames.len);
        assert(index == spec.depth);
        const memory_base: u32 = if (parent) |p| p.memory_base + p.memory.len else 0;
        const arena_mark = evm.arena.mark();
        const fast_base: [*]u256 = @ptrCast(&evm.stacks[index][stack_module.limit]);
        const frame = &evm.frames[index];
        if (evm.tracer != null and evm.tracer.?.step != null) {
            @branchHint(.cold);
            try evm.init_stepping_frame(frame, index, spec.code, spec.code_hash);
        }
        frame.raw_code = spec.code;
        frame.code_hash = spec.code_hash;
        frame.fast_base = fast_base;
        frame.fast_sp = fast_base;
        frame.tco_schedule = null;
        frame.tco_cursor = null;
        frame.jit_program = null;
        frame.jit_resume_offset = 0;
        frame.pc = 0;
        frame.gas = spec.gas;
        frame.refund = 0;
        frame.memory = evm.shared_memory.frame(memory_base);
        frame.memory_base = memory_base;
        frame.input = spec.input;
        frame.address = spec.address;
        frame.account = spec.account;
        frame.caller = spec.caller;
        frame.value = spec.value;
        frame.is_static = spec.is_static;
        frame.depth = spec.depth;
        frame.kind = spec.kind;
        frame.checkpoint = spec.checkpoint;
        frame.arena_mark = arena_mark;
        // A new frame starts with empty return data (EIP-211). The buffer is shared by every
        // frame; the parent's return data is replaced by this frame's output when it returns.
        evm.return_len = 0;
        evm.frames_len += 1;
    }

    noinline fn init_stepping_frame(
        evm: *Evm,
        frame: *Frame,
        index: u32,
        code: []const u8,
        code_hash: ?B256,
    ) Error!void {
        @branchHint(.cold);
        assert(evm.tracer != null and evm.tracer.?.step != null);
        frame.analyzed = try evm.analyze_frame_code(code, code_hash);
        frame.stack = stack_module.Stack.init(evm.stacks[index][0..stack_module.limit]);
    }

    /// A call's code analysis comes from the cache by code hash; init code and code that
    /// does not fit the cache are analyzed into the frame arena.
    noinline fn analyze_frame_code(
        evm: *Evm,
        code: []const u8,
        hash: ?B256,
    ) Error!bytecode.Analyzed {
        @branchHint(.cold);
        const code_hash = hash orelse return evm.arena.analyze_code(code);
        if (evm.code_cache.get(&code_hash)) |analyzed| {
            assert(analyzed.len == code.len);
            if (std.debug.runtime_safety) evm.code_cache.assert_source(&code_hash, code);
            return analyzed;
        }
        return evm.code_cache.put(&code_hash, code) orelse evm.arena.analyze_code(code);
    }

    /// Pop the top frame, applying create code deposit and journal rules.
    fn finish_frame(evm: *Evm, comptime fork: Fork, exit_initial: Exit) Error!Outcome {
        assert(evm.frames_len > 0);
        const frame = &evm.frames[evm.frames_len - 1];
        var exit = exit_initial;
        var output: []const u8 = if (exit == .return_ or exit == .revert)
            frame.memory.slice(frame.output_offset, frame.output_size)
        else
            &.{};
        if (frame.kind == .create and exit.status() == .success) {
            @branchHint(.cold);
            exit = try evm.deposit_code(fork, frame, output);
            output = &.{};
        }
        const status = exit.status();
        if (status != .success) {
            evm.state.revert(frame.checkpoint);
            if (frame.depth == 0) evm.state.clear_top_callee_touched();
        }
        if (status == .halt) output = &.{};
        // The return buffer never overlaps frame memory, so this copy is safe.
        if (output.len > 0) @memcpy(evm.return_buffer[0..output.len], output);
        const outcome = Outcome{
            .status = status,
            .exit = exit,
            .gas_remaining = if (status == .halt) 0 else frame.gas,
            .gas_refund = if (status == .success) frame.refund else 0,
            .output = evm.return_buffer[0..output.len],
            .created = if (frame.kind == .create and status == .success) frame.address else null,
        };
        if (evm.arena.used != frame.arena_mark) evm.arena.release(frame.arena_mark);
        evm.frames_len -= 1;
        return outcome;
    }

    noinline fn deposit_code(
        evm: *Evm,
        comptime fork: Fork,
        frame: *Frame,
        code: []const u8,
    ) Error!Exit {
        @branchHint(.cold);
        if (fork.at_least(.spurious_dragon) and code.len > evm.config.code_size_max) {
            return .code_size_limit;
        }
        if (fork.at_least(.london) and code.len > 0 and code[0] == 0xef) {
            return .invalid_code_prefix;
        }
        const cost = gas.code_deposit_byte * @as(u64, code.len);
        if (frame.gas < cost) {
            // Frontier: an unpaid deposit still succeeds, leaving empty code.
            return if (fork.at_least(.homestead)) .out_of_gas else .stop;
        }
        frame.gas -= cost;
        if (code.len > 0) try evm.state.set_code(frame.account, code);
        return .return_;
    }

    /// Deliver a child's outcome to the frame on top of the stack.
    fn resume_parent(evm: *Evm, outcome: Outcome) void {
        assert(evm.frames_len > 0);
        const parent = &evm.frames[evm.frames_len - 1];
        parent.gas += outcome.gas_remaining;
        if (outcome.status == .success) parent.refund += outcome.gas_refund;
        const output = outcome.output;
        if (output.len > 0 and output.ptr != evm.return_buffer.ptr) {
            std.mem.copyForwards(u8, evm.return_buffer[0..output.len], output);
        }
        evm.return_len = @intCast(output.len);
        const stepping = evm.tracer != null and evm.tracer.?.step != null;
        switch (parent.awaiting) {
            .call => {
                const ok: u256 = @intFromBool(outcome.status == .success);
                if (stepping) parent.stack.push(ok) else {
                    parent.fast_sp -= 1;
                    parent.fast_sp[0] = ok;
                }
                const count = @min(output.len, parent.return_size);
                if (count > 0) {
                    const destination = parent.memory.slice(parent.return_offset, count);
                    @memcpy(destination, evm.return_buffer[0..count]);
                }
            },
            .create => {
                const created = outcome.created orelse primitives.address_zero;
                const word: u256 = if (outcome.created != null)
                    primitives.address_to_u256(created)
                else
                    0;
                if (stepping) parent.stack.push(word) else {
                    parent.fast_sp -= 1;
                    parent.fast_sp[0] = word;
                }
                if (outcome.status == .success) evm.return_len = 0;
            },
        }
    }
};

/// CREATE address: keccak256(rlp([sender, nonce]))[12..].
pub fn create_address(sender: Address, nonce: u64) Address {
    var buffer: [1 + 21 + 9]u8 = undefined;
    var nonce_bytes: [9]u8 = undefined;
    const nonce_len = rlp_u64(nonce, &nonce_bytes);
    const payload_len = 21 + nonce_len;
    buffer[0] = 0xc0 + @as(u8, @intCast(payload_len));
    buffer[1] = 0x80 + 20;
    @memcpy(buffer[2..22], &sender);
    @memcpy(buffer[22..][0..nonce_len], nonce_bytes[0..nonce_len]);
    const hash = primitives.keccak256(buffer[0 .. 1 + payload_len]);
    return hash[12..32].*;
}

fn rlp_u64(value: u64, out: *[9]u8) usize {
    if (value == 0) {
        out[0] = 0x80;
        return 1;
    }
    if (value < 0x80) {
        out[0] = @intCast(value);
        return 1;
    }
    const byte_count: u8 = @intCast(8 - @clz(value) / 8);
    out[0] = 0x80 + byte_count;
    var i: u8 = 0;
    while (i < byte_count) : (i += 1) {
        out[1 + i] = @truncate(value >> @intCast(8 * (byte_count - 1 - i)));
    }
    return 1 + byte_count;
}

/// CREATE2 address: keccak256(0xff ++ sender ++ salt ++ keccak256(init_code))[12..].
pub fn create2_address(sender: Address, salt: u256, init_code: []const u8) Address {
    var buffer: [1 + 20 + 32 + 32]u8 = undefined;
    buffer[0] = 0xff;
    @memcpy(buffer[1..21], &sender);
    std.mem.writeInt(u256, buffer[21..53], salt, .big);
    buffer[53..85].* = primitives.keccak256(init_code);
    const hash = primitives.keccak256(&buffer);
    return hash[12..32].*;
}

test "evm: create addresses match known vectors" {
    // From the Ethereum yellow paper / EIP-1014 examples.
    const sender = primitives.hex_to_address("6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0");
    const expected0 = primitives.hex_to_address("cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d");
    const expected1 = primitives.hex_to_address("343c43a37d37dff08ae8c4a11544c718abb4fcf8");
    try std.testing.expectEqualSlices(u8, &expected0, &create_address(sender, 0));
    try std.testing.expectEqualSlices(u8, &expected1, &create_address(sender, 1));
    const expected2 = primitives.hex_to_address("4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38");
    try std.testing.expectEqualSlices(
        u8,
        &expected2,
        &create2_address(primitives.address_zero, 0, &.{0x00}),
    );
}
