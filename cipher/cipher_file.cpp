#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/osrng.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;
using CryptoPP::byte;

const int KEY_SIZE = 32;
const int IV_SIZE = 16;
const int SALT_SIZE = 16;
const int ITERATIONS = 100000;

void deriveKey(const string& password, const CryptoPP::byte* salt, CryptoPP::byte* key) {
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(key, KEY_SIZE, 0,
                    (const CryptoPP::byte*)password.data(), password.size(),
                    salt, SALT_SIZE,
                    ITERATIONS, 0.0f);
}

int encryptFile(const string& inFile, const string& outFile, const string& password) {
    // Читаем весь исходный файл в строку
    ifstream in(inFile, ios::binary);
    if (!in) {
        cerr << "Cannot open input file: " << inFile << endl;
        return 1;
    }
    string plain((istreambuf_iterator<char>(in)),
                  istreambuf_iterator<char>());
    in.close();

    // Генерируем случайные salt и IV
    AutoSeededRandomPool rng;
    CryptoPP::byte salt[SALT_SIZE];
    CryptoPP::byte iv[IV_SIZE];
    rng.GenerateBlock(salt, SALT_SIZE);
    rng.GenerateBlock(iv, IV_SIZE);

    // Ключ из пароля
    CryptoPP::byte key[KEY_SIZE];
    deriveKey(password, salt, key);

    // Шифруем
    string cipher;
    CBC_Mode<AES>::Encryption encryptor;
    encryptor.SetKeyWithIV(key, KEY_SIZE, iv);

    StringSource ss(plain, true,
        new StreamTransformationFilter(encryptor,
            new StringSink(cipher)));

    // Запись: salt + iv + ciphertext
    ofstream out(outFile, ios::binary);
    if (!out) {
        cerr << "Cannot open output file: " << outFile << endl;
        return 1;
    }
    out.write(reinterpret_cast<const char*>(salt), SALT_SIZE);
    out.write(reinterpret_cast<const char*>(iv), IV_SIZE);
    out.write(cipher.data(), cipher.size());
    out.close();

    return 0;
}

int decryptFile(const string& inFile, const string& outFile, const string& password) {
    ifstream in(inFile, ios::binary);
    if (!in) {
        cerr << "Cannot open input file: " << inFile << endl;
        return 1;
    }
    string data((istreambuf_iterator<char>(in)),
                 istreambuf_iterator<char>());
    in.close();

    if (data.size() < (size_t)(SALT_SIZE + IV_SIZE)) {
        cerr << "File too short" << endl;
        return 1;
    }

    const CryptoPP::byte* salt =
        reinterpret_cast<const CryptoPP::byte*>(data.data());
    const CryptoPP::byte* iv =
        reinterpret_cast<const CryptoPP::byte*>(data.data() + SALT_SIZE);
    const CryptoPP::byte* cipherData =
        reinterpret_cast<const CryptoPP::byte*>(data.data() + SALT_SIZE + IV_SIZE);
    size_t cipherLen = data.size() - SALT_SIZE - IV_SIZE;

    CryptoPP::byte key[KEY_SIZE];
    deriveKey(password, salt, key);

    string plain;
    CBC_Mode<AES>::Decryption decryptor;
    decryptor.SetKeyWithIV(key, KEY_SIZE, iv);

    try {
        StringSource ss(cipherData, cipherLen, true,
            new StreamTransformationFilter(decryptor,
                new StringSink(plain)));
    } catch (const CryptoPP::Exception& e) {
        cerr << "Decryption failed (wrong password or corrupted file): "
             << e.what() << endl;
        return 2;
    }

    ofstream out(outFile, ios::binary);
    if (!out) {
        cerr << "Cannot open output file: " << outFile << endl;
        return 1;
    }
    out.write(plain.data(), plain.size());
    out.close();

    return 0;
}

int main(int argc, char* argv[]) {
    if (argc != 5) {
        cerr << "Usage:\n"
             << "  " << argv[0] << " encrypt <in> <out> <password>\n"
             << "  " << argv[0] << " decrypt <in> <out> <password>\n";
        return 1;
    }

    string mode = argv[1];
    string inFile = argv[2];
    string outFile = argv[3];
    string password = argv[4];

    if (mode == "encrypt") {
        return encryptFile(inFile, outFile, password);
    } else if (mode == "decrypt") {
        return decryptFile(inFile, outFile, password);
    } else {
        cerr << "Unknown mode: " << mode << endl;
        return 1;
    }
}
