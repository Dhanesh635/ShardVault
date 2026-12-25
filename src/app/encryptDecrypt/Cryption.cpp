#include "Cryption.hpp"
#include "../chunker/FileChunker.hpp"
#include "../core/Action.hpp"
#include "../crypto/Aes256GcmEncryptionEngine.hpp"
#include "../fileHandling/ReadEnv.hpp"
#include "../jobs/JobQueue.hpp"
#include "../metadata/InMemoryMetadataStore.hpp"
#include "../storage/LocalFileStorageAdapter.hpp"

#include <iostream>
#include <optional>
#include <string>

using namespace std;
using namespace vault;

namespace {

struct LegacyTask {
    string filePath;
    Action action;
};

optional<LegacyTask> parseLegacyTask(const string& taskData, string& error) {
    size_t delimiter = taskData.rfind(',');
    if (delimiter == string::npos) {
        error = "invalid task data format";
        return nullopt;
    }

    string filePath = taskData.substr(0, delimiter);
    string actionText = taskData.substr(delimiter + 1);
    if (trim(filePath).empty()) {
        error = "task data is missing a file path";
        return nullopt;
    }

    optional<Action> action = parseAction(actionText);
    if (!action.has_value()) {
        error = "invalid task action: " + actionText;
        return nullopt;
    }

    return LegacyTask{filePath, action.value()};
}

bool processFile(const string& filePath, Action action, const string& password, string& error) {
    FileChunker chunker;
    VaultManifest manifest;
    if (!chunker.buildManifestForFile(filePath, action, manifest, error)) {
        return false;
    }

    Aes256GcmEncryptionEngine encryptionEngine;
    manifest.setAlgorithmId(encryptionEngine.algorithmId());

    LocalFileStorageAdapter storageAdapter;
    if (!storageAdapter.validateWritable(manifest, error)) {
        return false;
    }

    InMemoryMetadataStore metadataStore;
    JobQueue jobQueue;
    jobQueue.enqueueManifest(action, manifest);

    const CryptoKey key = CryptoKey::fromPassword(password);
    return jobQueue.executeAll(encryptionEngine, key, storageAdapter, metadataStore, manifest, error);
}

} // namespace

int executeCryption(const string& taskData) {
    string passwordError;
    optional<string> password = ReadEnv::readPassword(passwordError);
    if (!password.has_value()) {
        cerr << "Password error: " << passwordError << endl;
        return 1;
    }

    return executeCryption(taskData, password.value());
}

int executeCryption(const string& taskData, const string& password) {
    if (password.empty()) {
        cerr << "Invalid password: password must not be empty" << endl;
        return 1;
    }

    string error;
    optional<LegacyTask> task = parseLegacyTask(taskData, error);
    if (!task.has_value()) {
        cerr << "Task error: " << error << endl;
        return 1;
    }

    if (!processFile(task->filePath, task->action, password, error)) {
        cerr << "Task error: " << error << endl;
        return 1;
    }

    return 0;
}
