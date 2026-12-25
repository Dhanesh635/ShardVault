#include "CliApplication.hpp"

#include "../chunker/FileChunker.hpp"
#include "../crypto/Aes256GcmEncryptionEngine.hpp"
#include "../fileHandling/ReadEnv.hpp"
#include "../jobs/JobQueue.hpp"
#include "../metadata/InMemoryMetadataStore.hpp"
#include "../storage/LocalFileStorageAdapter.hpp"

#include <iostream>

using namespace std;

namespace vault {
namespace fs = filesystem;

int CliApplication::run(int argc, char* argv[]) {
    CliOptions options;
    if (!parseOptions(argc, argv, options)) {
        bool askedForHelp = argc == 2 && (string(argv[1]) == "-h" || string(argv[1]) == "--help");
        return askedForHelp ? 0 : 1;
    }

    FileChunker chunker;
    VaultManifest manifest;
    string error;
    if (!chunker.buildManifestForDirectory(options.targetPath, options.action, manifest, error)) {
        cerr << "Manifest error: " << error << endl;
        return 1;
    }

    Aes256GcmEncryptionEngine encryptionEngine;
    manifest.setAlgorithmId(encryptionEngine.algorithmId());

    if (manifest.empty()) {
        cout << "No regular files found. Nothing to do." << endl;
        return 0;
    }

    string keyError;
    optional<string> password = ReadEnv::readPassword(keyError);
    if (!password.has_value()) {
        cerr << "Password error: " << keyError << endl;
        return 1;
    }

    LocalFileStorageAdapter storageAdapter;
    if (!storageAdapter.validateWritable(manifest, error)) {
        cerr << "Storage error: " << error << endl;
        cerr << "Aborting before modifying any files." << endl;
        return 1;
    }

    InMemoryMetadataStore metadataStore;
    JobQueue jobQueue;
    jobQueue.enqueueManifest(options.action, manifest);

    const CryptoKey key = CryptoKey::fromPassword(password.value());
    if (!jobQueue.executeAll(encryptionEngine, key, storageAdapter, metadataStore, manifest, error)) {
        cerr << "Job error: " << error << endl;
        return 1;
    }

    cout << "Processed " << manifest.fileCount()
         << " file(s) across " << manifest.chunkCount()
         << " chunk(s) using " << encryptionEngine.algorithmId() << "."
         << endl;

    return 0;
}

bool CliApplication::parseOptions(int argc, char* argv[], CliOptions& options) const {
    if (argc == 1) {
        return readInteractiveInput(options);
    }

    if (argc == 2 && (string(argv[1]) == "-h" || string(argv[1]) == "--help")) {
        printUsage(argv[0]);
        return false;
    }

    if (argc != 3) {
        printUsage(argv[0]);
        return false;
    }

    options.targetPath = argv[1];
    string actionInput = argv[2];

    optional<Action> action = parseAction(actionInput);
    if (!action.has_value()) {
        cerr << "Invalid action: " << actionInput << endl;
        cerr << "Expected 'encrypt' or 'decrypt'." << endl;
        return false;
    }

    options.action = action.value();
    return true;
}

bool CliApplication::readInteractiveInput(CliOptions& options) const {
    string directory;
    string actionInput;

    cout << "Enter the directory path: ";
    if (!getline(cin, directory)) {
        cerr << "Failed to read directory path." << endl;
        return false;
    }

    cout << "Enter the action (encrypt/decrypt): ";
    if (!getline(cin, actionInput)) {
        cerr << "Failed to read action." << endl;
        return false;
    }

    optional<Action> action = parseAction(actionInput);
    if (!action.has_value()) {
        cerr << "Invalid action: " << actionInput << endl;
        cerr << "Expected 'encrypt' or 'decrypt'." << endl;
        return false;
    }

    options.targetPath = fs::path(directory);
    options.action = action.value();
    return true;
}

void CliApplication::printUsage(const char* programName) const {
    cerr << "Usage: " << programName << " <directory> <encrypt|decrypt>" << endl;
    cerr << "Or run without arguments for interactive prompts." << endl;
}

} // namespace vault
