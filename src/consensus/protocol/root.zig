//! Rollup protocol types: frames, channels, batches, L1 info, deposits, system config.
//! Mirrors base/base `crates/consensus/protocol`.

const std = @import("std");

pub const block = @import("block.zig");
pub const frame = @import("frame.zig");
pub const pq_frame = @import("pq_frame.zig");
pub const channel = @import("channel.zig");
pub const brotli = @import("brotli.zig");
pub const rollup_config = @import("rollup_config.zig");
pub const rollup_json = @import("rollup_json.zig");
pub const system_config = @import("system_config.zig");
pub const l2_system_config = @import("l2_system_config.zig");
pub const log = @import("log.zig");
pub const deposits = @import("deposits.zig");
pub const l1_info = @import("l1_info.zig");
pub const batch = @import("batch.zig");
pub const batch_reader = @import("batch_reader.zig");
pub const span_batch = @import("span_batch.zig");

pub const BlockId = block.BlockId;
pub const BlockInfo = block.BlockInfo;
pub const L2BlockInfo = block.L2BlockInfo;
pub const Frame = frame.Frame;
pub const PqChannelEnvelope = pq_frame.PqChannelEnvelope;
pub const derivation_version_pq = pq_frame.derivation_version_pq;
pub const ChannelId = frame.ChannelId;
pub const Channel = channel.Channel;
pub const RollupConfig = rollup_config.RollupConfig;
pub const Upgrade = rollup_config.Upgrade;
pub const Feature = rollup_config.Feature;
pub const SystemConfig = system_config.SystemConfig;
pub const DepositTx = deposits.DepositTx;
pub const L1BlockInfo = l1_info.L1BlockInfo;
pub const SingleBatch = batch.SingleBatch;
pub const SpanBatch = span_batch.SpanBatch;
pub const RawSpanBatch = span_batch.RawSpanBatch;

test {
    std.testing.refAllDecls(@This());
}
