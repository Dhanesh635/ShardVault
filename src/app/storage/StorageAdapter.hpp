#ifndef VAULT_STORAGE_STORAGE_ADAPTER_HPP
#define VAULT_STORAGE_STORAGE_ADAPTER_HPP

#include "../crypto/EncryptionEngine.hpp"
#include "../manifest/Manifest.hpp"

#include <string>

namespace vault {

class StorageAdapter {
public:
    virtual ~StorageAdapter() = default;

    virtual std::string adapterId() const = 0;

    virtual bool validateWritable(
        const VaultManifest& manifest,
        std::string& error
    ) const = 0;

    virtual bool prepareWrite(
        const VaultManifest& manifest,
        std::string& error
    ) = 0;

    virtual bool readChunk(
        const FileManifest& file,
        const ChunkManifest& chunk,
        ByteBuffer& output,
        std::string& error
    ) const = 0;

    virtual bool writeChunk(
        const FileManifest& file,
        const ChunkManifest& chunk,
        const ByteBuffer& input,
        std::string& error
    ) = 0;

    virtual bool commitWrite(
        const VaultManifest& manifest,
        std::string& error
    ) = 0;

    virtual void discardWrite(
        const VaultManifest& manifest
    ) = 0;
};

} // namespace vault

#endif
