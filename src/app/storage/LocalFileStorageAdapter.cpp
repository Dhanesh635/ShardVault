#include "LocalFileStorageAdapter.hpp"

#include <filesystem>
#include <fstream>
#include <ios>
#include <system_error>

using namespace std;

namespace vault {
namespace fs = filesystem;

string LocalFileStorageAdapter::adapterId() const {
    return "local-file-staged-replace";
}

bool LocalFileStorageAdapter::validateWritable(const VaultManifest& manifest, string& error) const {
    for (const FileManifest& file : manifest.files()) {
        fstream stream(file.sourcePath, ios::in | ios::out | ios::binary);
        if (!stream.is_open()) {
            error = "unable to open file for update: " + file.sourcePath;
            return false;
        }
    }

    return true;
}

bool LocalFileStorageAdapter::prepareWrite(const VaultManifest& manifest, string& error) {
    for (const FileManifest& file : manifest.files()) {
        const string tempPath = tempPathFor(file);
        error_code removeError;
        fs::remove(tempPath, removeError);
        if (removeError) {
            error = "unable to remove stale temp file: " + tempPath + ": " + removeError.message();
            discardWrite(manifest);
            return false;
        }

        ofstream output(tempPath, ios::binary | ios::trunc);
        if (!output.is_open()) {
            error = "unable to create temp output file: " + tempPath;
            discardWrite(manifest);
            return false;
        }
    }

    return true;
}

bool LocalFileStorageAdapter::readChunk(
    const FileManifest& file,
    const ChunkManifest& chunk,
    ByteBuffer& output,
    string& error
) const {
    ifstream stream(file.sourcePath, ios::binary);
    if (!stream.is_open()) {
        error = "unable to open file for reading: " + file.sourcePath;
        return false;
    }

    output.assign((size_t)chunk.storedSize, 0);
    if (chunk.storedSize == 0) {
        return true;
    }

    stream.seekg((streamoff)chunk.offset, ios::beg);
    if (!stream.good()) {
        error = "unable to seek file for reading: " + file.sourcePath;
        return false;
    }

    stream.read((char*)output.data(), (streamsize)output.size());
    if (stream.gcount() != (streamsize)output.size()) {
        error = "unable to read complete chunk from: " + file.sourcePath;
        return false;
    }

    return true;
}

bool LocalFileStorageAdapter::writeChunk(
    const FileManifest& file,
    const ChunkManifest&,
    const ByteBuffer& input,
    string& error
) {
    const string tempPath = tempPathFor(file);
    ofstream stream(tempPath, ios::binary | ios::app);
    if (!stream.is_open()) {
        error = "unable to open temp output file for writing: " + tempPath;
        return false;
    }

    if (input.empty()) {
        return true;
    }

    stream.write((const char*)input.data(), (streamsize)input.size());
    if (!stream.good()) {
        error = "unable to write chunk to temp output file: " + tempPath;
        return false;
    }

    return true;
}

bool LocalFileStorageAdapter::commitWrite(const VaultManifest& manifest, string& error) {
    for (const FileManifest& file : manifest.files()) {
        const string tempPath = tempPathFor(file);
        error_code renameError;
        fs::rename(tempPath, file.sourcePath, renameError);
        if (renameError) {
            error = "unable to replace file with staged output: " + file.sourcePath + ": " + renameError.message();
            discardWrite(manifest);
            return false;
        }
    }

    return true;
}

void LocalFileStorageAdapter::discardWrite(const VaultManifest& manifest) {
    for (const FileManifest& file : manifest.files()) {
        error_code removeError;
        fs::remove(tempPathFor(file), removeError);
    }
}

string LocalFileStorageAdapter::tempPathFor(const FileManifest& file) const {
    return file.sourcePath + ".sdfv.tmp";
}

} // namespace vault
