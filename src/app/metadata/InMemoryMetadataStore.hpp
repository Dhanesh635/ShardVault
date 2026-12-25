#ifndef VAULT_METADATA_IN_MEMORY_METADATA_STORE_HPP
#define VAULT_METADATA_IN_MEMORY_METADATA_STORE_HPP

#include "MetadataStore.hpp"

namespace vault {

class InMemoryMetadataStore : public MetadataStore {
public:
    bool saveManifest(
        const VaultManifest& manifest,
        std::string& error
    ) override;

    std::optional<VaultManifest> loadLatest(
        std::string& error
    ) const override;

private:
    std::optional<VaultManifest> latestManifest_;
};

} // namespace vault

#endif
