#include "Manifest.hpp"

#include <utility>

using namespace std;

namespace vault {

void VaultManifest::setRootPath(string rootPath) {
    rootPath_ = move(rootPath);
}

void VaultManifest::setAlgorithmId(string algorithmId) {
    algorithmId_ = move(algorithmId);
}

void VaultManifest::addFile(FileManifest file) {
    files_.push_back(move(file));
}

const string& VaultManifest::rootPath() const {
    return rootPath_;
}

const string& VaultManifest::algorithmId() const {
    return algorithmId_;
}

const vector<FileManifest>& VaultManifest::files() const {
    return files_;
}

bool VaultManifest::empty() const {
    return files_.empty();
}

size_t VaultManifest::fileCount() const {
    return files_.size();
}

size_t VaultManifest::chunkCount() const {
    size_t total = 0;
    for (const FileManifest& file : files_) {
        total += file.chunks.size();
    }
    return total;
}

} // namespace vault
