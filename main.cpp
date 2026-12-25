#include "src/app/cli/CliApplication.hpp"

using namespace vault;

int main(int argc, char* argv[]) {
    CliApplication app;
    return app.run(argc, argv);
}
