import mongoose from "mongoose";

const batchSchema = new mongoose.Schema(
  {
    // Legacy single-document storage. New batches use BatchChunk documents so
    // large captures do not hit MongoDB's 16 MB per-document limit.
    sysmonRecords: { type: [mongoose.Schema.Types.Mixed], default: [] },
    zeekRecords: { type: [mongoose.Schema.Types.Mixed], default: [] },
    normalizedEvents: { type: [mongoose.Schema.Types.Mixed], default: [] },
    correlations: { type: [mongoose.Schema.Types.Mixed], default: [] },
    warnings: { type: mongoose.Schema.Types.Mixed, default: null },
    skippedEventIds: { type: mongoose.Schema.Types.Mixed, default: {} },
    chunked: { type: Boolean, default: false },
    counts: { type: mongoose.Schema.Types.Mixed, default: null },
  },
  { timestamps: true },
);

const chunkSchema = new mongoose.Schema(
  {
    batchId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "OcsfBatch",
      index: true,
      required: true,
    },
    kind: { type: String, required: true, index: true },
    index: { type: Number, required: true },
    items: { type: [mongoose.Schema.Types.Mixed], default: [] },
  },
  { timestamps: true },
);

chunkSchema.index({ batchId: 1, kind: 1, index: 1 });

const Batch =
  mongoose.models.OcsfBatch || mongoose.model("OcsfBatch", batchSchema);
const BatchChunk =
  mongoose.models.OcsfBatchChunk ||
  mongoose.model("OcsfBatchChunk", chunkSchema);

const CHUNK_SIZE = 500;
const BATCH_KINDS = [
  "sysmonRecords",
  "zeekRecords",
  "normalizedEvents",
  "correlations",
];

let memoryBatch = null;

export async function connect(uri) {
  if (!uri) {
    console.warn("MONGODB_URI not configured; using in-memory storage.");
    return false;
  }

  try {
    await mongoose.connect(uri, { serverSelectionTimeoutMS: 3000 });
    console.log("MongoDB connected.");
    return true;
  } catch (error) {
    console.warn(`MongoDB unavailable; using in-memory storage: ${error.message}`);
    return false;
  }
}

function splitIntoChunks(items, size) {
  const chunks = [];
  for (let index = 0; index < items.length; index += size) {
    chunks.push(items.slice(index, index + size));
  }
  return chunks;
}

export async function saveBatch(batch) {
  memoryBatch = {
    ...batch,
    createdAt: new Date().toISOString(),
  };

  if (mongoose.connection.readyState !== 1) {
    return memoryBatch;
  }

  let meta = null;

  try {
    meta = await Batch.create({
      chunked: true,
      warnings: batch.warnings ?? null,
      skippedEventIds: batch.skippedEventIds ?? {},
      counts: Object.fromEntries(
        BATCH_KINDS.map((kind) => [kind, batch[kind]?.length ?? 0]),
      ),
    });

    for (const kind of BATCH_KINDS) {
      const chunks = splitIntoChunks(batch[kind] ?? [], CHUNK_SIZE);
      for (let index = 0; index < chunks.length; index += 1) {
        await BatchChunk.create({
          batchId: meta._id,
          kind,
          index,
          items: chunks[index],
        });
      }
    }

    memoryBatch.persisted = true;
    console.log(
      `Persisted batch to MongoDB (${BATCH_KINDS.map((k) => `${k}=${batch[k]?.length ?? 0}`).join(", ")}, ${Math.ceil((batch.sysmonRecords?.length ?? 0) / CHUNK_SIZE) + Math.ceil((batch.zeekRecords?.length ?? 0) / CHUNK_SIZE) + Math.ceil((batch.normalizedEvents?.length ?? 0) / CHUNK_SIZE) + Math.ceil((batch.correlations?.length ?? 0) / CHUNK_SIZE)} chunks).`,
    );
    return memoryBatch;
  } catch (error) {
    console.warn(
      `Batch not persisted to MongoDB (${error.message}); kept in memory for this session.`,
    );
    memoryBatch.persisted = false;

    // Remove any partial chunks so a failed save does not leave a corrupt batch.
    if (meta?._id) {
      await BatchChunk.deleteMany({ batchId: meta._id }).catch(() => {});
      await Batch.deleteOne({ _id: meta._id }).catch(() => {});
    }

    return memoryBatch;
  }
}

export async function loadLatestBatch() {
  if (mongoose.connection.readyState === 1) {
    const latest = await Batch.findOne().sort({ createdAt: -1 }).lean();

    if (latest) {
      if (latest.chunked) {
        const chunks = await BatchChunk.find({ batchId: latest._id })
          .sort({ kind: 1, index: 1 })
          .lean();

        const loaded = {
          sysmonRecords: [],
          zeekRecords: [],
          normalizedEvents: [],
          correlations: [],
          warnings: latest.warnings ?? null,
          skippedEventIds: latest.skippedEventIds ?? {},
          createdAt: latest.createdAt,
        };

        for (const chunk of chunks) {
          if (loaded[chunk.kind]) {
            loaded[chunk.kind].push(...chunk.items);
          }
        }

        return loaded;
      }

      return {
        sysmonRecords: latest.sysmonRecords ?? [],
        zeekRecords: latest.zeekRecords ?? [],
        normalizedEvents: latest.normalizedEvents ?? [],
        correlations: latest.correlations ?? [],
        warnings: latest.warnings ?? null,
        skippedEventIds: latest.skippedEventIds ?? {},
        createdAt: latest.createdAt,
      };
    }
  }

  return memoryBatch;
}

export async function listEvents() {
  const batch = await loadLatestBatch();
  return batch?.normalizedEvents ?? [];
}
