#ifndef VAULT_JOBS_JOB_QUEUE_HPP
#define VAULT_JOBS_JOB_QUEUE_HPP

#include "../core/Action.hpp"
#include "../crypto/EncryptionEngine.hpp"
#include "../manifest/Manifest.hpp"
#include "../metadata/MetadataStore.hpp"
#include "../storage/StorageAdapter.hpp"

#include <queue>

namespace vault {

struct VaultJob {
    Action action;
    FileManifest file;
    ChunkManifest chunk;
};

class JobQueue {
public:
    void enqueue(const VaultJob& job);
    void enqueueManifest(Action action, const VaultManifest& manifest);

    bool executeAll(
        const EncryptionEngine& encryptionEngine,
        const CryptoKey& key,
        StorageAdapter& storageAdapter,
        MetadataStore& metadataStore,
        const VaultManifest& manifest,
        std::string& error
    );

    bool empty() const;
    std::size_t size() const;

private:
    bool executeJob(
        const VaultJob& job,
        const EncryptionEngine& encryptionEngine,
        const CryptoKey& key,
        StorageAdapter& storageAdapter,
        std::string& error
    ) const;

    std::queue<VaultJob> jobs_;
};

} // namespace vault

#endif
