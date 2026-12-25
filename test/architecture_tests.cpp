#include "src/app/chunker/FileChunker.hpp"
#include "src/app/core/Action.hpp"
#include "src/app/crypto/Aes256GcmEncryptionEngine.hpp"
#include "src/app/jobs/JobQueue.hpp"
#include "src/app/metadata/InMemoryMetadataStore.hpp"
#include "src/app/storage/LocalFileStorageAdapter.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>

using namespace std;
using namespace vault;
namespace fs = filesystem;

namespace {

void writeTextFile(const fs::path& path, const string& content) {
    ofstream output(path, ios::binary);
    output << content;
}

string readTextFile(const fs::path& path) {
    ifstream input(path, ios::binary);
    return string(istreambuf_iterator<char>(input), istreambuf_iterator<char>());
}

} // namespace

int main() {
    assert(parseAction("encrypt").value() == Action::Encrypt);
    assert(parseAction("DeCrYpT").value() == Action::Decrypt);
    assert(!parseAction("rotate").has_value());

    Aes256GcmEncryptionEngine engine;
    CryptoKey key = CryptoKey::fromPassword("correct horse battery staple");
    EncryptionContext context;
    ByteBuffer plaintext{'A', 'B', 'C'};
    ByteBuffer ciphertext;
    ByteBuffer decrypted;
    string error;

    assert(engine.encrypt(plaintext, key, context, ciphertext, error));
    assert(ciphertext != plaintext);
    assert(ciphertext.size() > plaintext.size());
    assert(ciphertext[0] == 'S');
    assert(ciphertext[1] == 'D');
    assert(ciphertext[2] == 'F');
    assert(ciphertext[3] == 'V');
    assert(engine.decrypt(ciphertext, key, context, decrypted, error));
    assert(decrypted == plaintext);

    ByteBuffer tamperedPacket = ciphertext;
    tamperedPacket.back() ^= 0x01;
    assert(!engine.decrypt(tamperedPacket, key, context, decrypted, error));
    assert(decrypted.empty());

    // Empty file (0-byte) round-trip check
    ByteBuffer emptyPlaintext;
    ByteBuffer emptyCiphertext;
    ByteBuffer emptyDecrypted;
    assert(engine.encrypt(emptyPlaintext, key, context, emptyCiphertext, error));
    assert(emptyCiphertext.size() == 78);
    assert(engine.decrypt(emptyCiphertext, key, context, emptyDecrypted, error));
    assert(emptyDecrypted.empty());

    const fs::path workdir = fs::current_path() / "test" / "tmp_architecture_cpp";
    const fs::path inputDir = workdir / "input";
    const fs::path sampleFile = inputDir / "sample.txt";

    fs::remove_all(workdir);
    fs::create_directories(inputDir);
    writeTextFile(sampleFile, "abcdefghij");
    const string original = readTextFile(sampleFile);

    FileChunker chunker(4);
    VaultManifest encryptManifest;
    assert(chunker.buildManifestForDirectory(inputDir, Action::Encrypt, encryptManifest, error));
    encryptManifest.setAlgorithmId(engine.algorithmId());

    assert(encryptManifest.fileCount() == 1);
    assert(encryptManifest.chunkCount() == 3);
    assert(encryptManifest.files().front().chunks[0].offset == 0);
    assert(encryptManifest.files().front().chunks[1].offset == 4);
    assert(encryptManifest.files().front().chunks[2].plainSize == 2);

    LocalFileStorageAdapter storage;
    assert(storage.validateWritable(encryptManifest, error));

    InMemoryMetadataStore metadata;
    JobQueue encryptQueue;
    encryptQueue.enqueueManifest(Action::Encrypt, encryptManifest);
    assert(encryptQueue.size() == 3);
    assert(encryptQueue.executeAll(engine, key, storage, metadata, encryptManifest, error));
    const string encrypted = readTextFile(sampleFile);
    assert(encrypted != original);
    assert(encrypted.size() > original.size());
    assert(encrypted.rfind("SDFV", 0) == 0);

    optional<VaultManifest> latest = metadata.loadLatest(error);
    assert(latest.has_value());
    assert(latest->algorithmId() == "aes-256-gcm-pbkdf2-sha256-v1");

    VaultManifest decryptManifest;
    assert(chunker.buildManifestForDirectory(inputDir, Action::Decrypt, decryptManifest, error));
    decryptManifest.setAlgorithmId(engine.algorithmId());
    assert(decryptManifest.chunkCount() == 3);
    assert(decryptManifest.files().front().chunks[0].plainSize == 4);

    JobQueue decryptQueue;
    decryptQueue.enqueueManifest(Action::Decrypt, decryptManifest);
    assert(decryptQueue.executeAll(engine, key, storage, metadata, decryptManifest, error));
    assert(readTextFile(sampleFile) == original);

    assert(chunker.buildManifestForDirectory(inputDir, Action::Encrypt, encryptManifest, error));
    encryptManifest.setAlgorithmId(engine.algorithmId());
    JobQueue tamperEncryptQueue;
    tamperEncryptQueue.enqueueManifest(Action::Encrypt, encryptManifest);
    assert(tamperEncryptQueue.executeAll(engine, key, storage, metadata, encryptManifest, error));

    string tamperedFile = readTextFile(sampleFile);
    tamperedFile.back() ^= 0x01;
    writeTextFile(sampleFile, tamperedFile);
    assert(chunker.buildManifestForDirectory(inputDir, Action::Decrypt, decryptManifest, error));
    decryptManifest.setAlgorithmId(engine.algorithmId());

    JobQueue tamperDecryptQueue;
    tamperDecryptQueue.enqueueManifest(Action::Decrypt, decryptManifest);
    assert(!tamperDecryptQueue.executeAll(engine, key, storage, metadata, decryptManifest, error));
    assert(error.find("authentication failed") != string::npos);
    assert(readTextFile(sampleFile) == tamperedFile);
    assert(!fs::exists(sampleFile.string() + ".sdfv.tmp"));

    fs::remove_all(workdir);
    cout << "Architecture tests passed." << endl;
    return 0;
}
