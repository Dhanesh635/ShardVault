#include "FileChunker.hpp"

#include "../crypto/EncryptedChunkFormat.hpp"

#include <algorithm>
#include <fstream>
#include <system_error>
#include <utility>
#include <vector>

using namespace std;

namespace vault {
namespace fs = filesystem;

FileChunker::FileChunker(uint64_t chunkSize)
    : chunkSize_(chunkSize == 0 ? DefaultChunkSize : chunkSize) {}

bool FileChunker::buildManifestForDirectory(
    const fs::path& rootPath,
    Action action,
    VaultManifest& manifest,
    string& error
) const {
    error_code pathError;
    if (!fs::exists(rootPath, pathError) || !fs::is_directory(rootPath, pathError)) {
        error = "invalid directory path: " + rootPath.string();
        return false;
    }
    if (pathError) {
        error = "unable to inspect directory: " + pathError.message();
        return false;
    }

    vector<fs::path> files;
    fs::recursive_directory_iterator it(
        rootPath,
        fs::directory_options::skip_permission_denied,
        pathError
    );
    if (pathError) {
        error = "unable to scan directory: " + pathError.message();
        return false;
    }

    const fs::recursive_directory_iterator endIt;
    while (it != endIt) {
        const fs::directory_entry& entry = *it;
        error_code entryError;
        if (entry.is_regular_file(entryError) && entry.path().filename() != ".env") {
            files.push_back(entry.path());
        }
        if (entryError) {
            error = "unable to inspect path " + entry.path().string() + ": " + entryError.message();
            return false;
        }

        it.increment(pathError);
        if (pathError) {
            error = "unable to continue directory scan: " + pathError.message();
            return false;
        }
    }

    sort(files.begin(), files.end());

    manifest = VaultManifest{};
    manifest.setRootPath(rootPath.string());

    for (size_t i = 0; i < files.size(); ++i) {
        if (!appendFile(rootPath, files[i], i, action, manifest, error)) {
            return false;
        }
    }

    return true;
}

bool FileChunker::buildManifestForFile(
    const fs::path& filePath,
    Action action,
    VaultManifest& manifest,
    string& error
) const {
    error_code pathError;
    if (!fs::exists(filePath, pathError) || !fs::is_regular_file(filePath, pathError)) {
        error = "invalid file path: " + filePath.string();
        return false;
    }
    if (pathError) {
        error = "unable to inspect file: " + pathError.message();
        return false;
    }

    manifest = VaultManifest{};
    manifest.setRootPath(filePath.parent_path().string());
    return appendFile(filePath.parent_path(), filePath, 0, action, manifest, error);
}

uint64_t FileChunker::chunkSize() const {
    return chunkSize_;
}

bool FileChunker::appendFile(
    const fs::path& rootPath,
    const fs::path& filePath,
    size_t fileIndex,
    Action action,
    VaultManifest& manifest,
    string& error
) const {
    if (action == Action::Encrypt) {
        return appendPlaintextFile(rootPath, filePath, fileIndex, manifest, error);
    }

    return appendEncryptedFile(rootPath, filePath, fileIndex, manifest, error);
}

bool FileChunker::appendPlaintextFile(
    const fs::path& rootPath,
    const fs::path& filePath,
    size_t fileIndex,
    VaultManifest& manifest,
    string& error
) const {
    error_code sizeError;
    const uint64_t fileSize = (uint64_t)fs::file_size(filePath, sizeError);
    if (sizeError) {
        error = "unable to read file size for " + filePath.string() + ": " + sizeError.message();
        return false;
    }

    error_code relativeError;
    fs::path relativePath = fs::relative(filePath, rootPath, relativeError);
    if (relativeError || relativePath.empty()) {
        relativePath = filePath.filename();
    }

    FileManifest file;
    file.fileId = "file-" + to_string(fileIndex);
    file.sourcePath = filePath.string();
    file.relativePath = relativePath.string();
    file.plainSize = fileSize;

    // Empty files still get 1 zero-byte chunk so they round-trip with a valid SDFV header
    const uint64_t chunkTotal = fileSize == 0
        ? 1
        : ((fileSize + chunkSize_ - 1) / chunkSize_);

    for (uint64_t i = 0; i < chunkTotal; ++i) {
        const uint64_t offset = i * chunkSize_;
        const uint64_t remaining = fileSize > offset ? fileSize - offset : 0;
        const uint64_t plainSize = min(chunkSize_, remaining);

        ChunkManifest chunk;
        chunk.index = (size_t)i;
        chunk.offset = offset;
        chunk.plainSize = plainSize;
        chunk.storedSize = plainSize;
        chunk.storageKey = file.sourcePath;
        chunk.chunkId = file.fileId + ":chunk-" + to_string(i);
        file.chunks.push_back(move(chunk));
    }

    manifest.addFile(move(file));
    return true;
}

bool FileChunker::appendEncryptedFile(
    const fs::path& rootPath,
    const fs::path& filePath,
    size_t fileIndex,
    VaultManifest& manifest,
    string& error
) const {
    error_code sizeError;
    const uint64_t fileSize = (uint64_t)fs::file_size(filePath, sizeError);
    if (sizeError) {
        error = "unable to read file size for " + filePath.string() + ": " + sizeError.message();
        return false;
    }

    error_code relativeError;
    fs::path relativePath = fs::relative(filePath, rootPath, relativeError);
    if (relativeError || relativePath.empty()) {
        relativePath = filePath.filename();
    }

    ifstream input(filePath, ios::binary);
    if (!input.is_open()) {
        error = "unable to open encrypted file for header scan: " + filePath.string();
        return false;
    }

    FileManifest file;
    file.fileId = "file-" + to_string(fileIndex);
    file.sourcePath = filePath.string();
    file.relativePath = relativePath.string();
    file.plainSize = 0;

    uint64_t offset = 0;
    size_t chunkIndex = 0;
    while (offset < fileSize) {
        input.clear();
        input.seekg((streamoff)offset, ios::beg);
        if (!input.good()) {
            error = "unable to seek encrypted file during header scan: " + filePath.string();
            return false;
        }

        EncryptedChunkHeader header;
        string headerError;
        if (!readEncryptedChunkHeader(input, header, headerError)) {
            error = "invalid encrypted file " + filePath.string() + ": " + headerError;
            return false;
        }

        const uint64_t packetSize = header.packetSize();
        if (packetSize == 0 || offset + packetSize > fileSize) {
            error = "invalid encrypted file " + filePath.string() + ": chunk packet exceeds file size";
            return false;
        }

        ChunkManifest chunk;
        chunk.index = chunkIndex;
        chunk.offset = offset;
        chunk.plainSize = header.plainSize;
        chunk.storedSize = packetSize;
        chunk.storageKey = file.sourcePath;
        chunk.chunkId = file.fileId + ":chunk-" + to_string(chunkIndex);
        file.chunks.push_back(move(chunk));

        file.plainSize += header.plainSize;
        offset += packetSize;
        ++chunkIndex;
    }

    if (fileSize == 0 || file.chunks.empty()) {
        error = "invalid encrypted file " + filePath.string() + ": missing encrypted chunk header";
        return false;
    }

    manifest.addFile(move(file));
    return true;
}

} // namespace vault
