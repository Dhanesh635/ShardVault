#include "ReadEnv.hpp"
#include "../core/Action.hpp"

#include <fstream>
#include <optional>
#include <sstream>
#include <string>

using namespace std;
using namespace vault;

namespace {

optional<string> extractPasswordText(const string& content) {
    istringstream lines(content);
    string line;
    optional<string> rawPassword;

    while (getline(lines, line)) {
        string cleaned = trim(line);
        if (cleaned.empty() || cleaned[0] == '#') {
            continue;
        }

        size_t delimiter = cleaned.find('=');
        if (delimiter == string::npos) {
            if (!rawPassword.has_value()) {
                rawPassword = cleaned;
            }
            continue;
        }

        string name = trim(cleaned.substr(0, delimiter));
        if (name == "VAULT_PASSWORD" || name == "PASSWORD" || name == "KEY") {
            return trim(cleaned.substr(delimiter + 1));
        }
    }

    return rawPassword;
}

} // namespace

optional<string> ReadEnv::readPassword(string& error, const string& envPath) {
    ifstream input(envPath);
    if (!input.is_open()) {
        error = "missing .env file; create one containing VAULT_PASSWORD=<password>";
        return nullopt;
    }

    stringstream buffer;
    buffer << input.rdbuf();

    optional<string> password = extractPasswordText(buffer.str());
    if (!password.has_value() || password->empty()) {
        error = "missing password in .env; expected VAULT_PASSWORD=<password>";
        return nullopt;
    }

    return password;
}
