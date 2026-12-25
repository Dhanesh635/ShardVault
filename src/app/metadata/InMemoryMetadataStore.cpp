#include "InMemoryMetadataStore.hpp"

using namespace std;

namespace vault {

bool InMemoryMetadataStore::saveManifest(const VaultManifest& manifest, string&) {
    latestManifest_ = manifest;
    return true;
}

optional<VaultManifest> InMemoryMetadataStore::loadLatest(string& error) const {
    if (!latestManifest_.has_value()) {
        error = "no manifest has been saved";
        return nullopt;
    }

    return latestManifest_;
}

} // namespace vault
