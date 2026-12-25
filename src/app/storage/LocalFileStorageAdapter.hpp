#ifndef VAULT_STORAGE_LOCAL_FILE_STORAGE_ADAPTER_HPP
#define VAULT_STORAGE_LOCAL_FILE_STORAGE_ADAPTER_HPP

#include "StorageAdapter.hpp"

namespace vault {

class LocalFileStorageAdapter : public StorageAdapter {
public:
    std::string adapterId() const override;

    bool validateWritable(
        const VaultManifest& manifest,
        std::string& error
    ) const override;

    bool prepareWrite(
        const VaultManifest& manifest,
        std::string& error
    ) override;

    bool readChunk(
        const FileManifest& file,
        const ChunkManifest& chunk,
        ByteBuffer& output,
        std::string& error
    ) const override;

    bool writeChunk(
        const FileManifest& file,
        const ChunkManifest& chunk,
        const ByteBuffer& input,
        std::string& error
    ) override;

    bool commitWrite(
        const VaultManifest& manifest,
        std::string& error
    ) override;

    void discardWrite(
        const VaultManifest& manifest
    ) override;

private:
    std::string tempPathFor(const FileManifest& file) const;
};

} // namespace vault

#endif
