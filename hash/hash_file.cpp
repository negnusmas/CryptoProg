#include <iostream>
#include <string>
#include <cryptopp/sha.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cerr << "Usage: " << argv[0] << " <file>" << endl;
        return 1;
    }

    string result;
    SHA256 hash;

    try {
        FileSource file(argv[1], true,
            new HashFilter(hash,
                new HexEncoder(
                    new StringSink(result))));
    } catch (const CryptoPP::Exception& e) {
        cerr << "Crypto++ error: " << e.what() << endl;
        return 2;
    }

    cout << result << endl;
    return 0;
}
