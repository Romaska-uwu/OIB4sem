#include <iostream>
#include <fstream>
#include <string>
#include <cstring>

// Подключаем заголовочные файлы Crypto++
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/sha.h>
#include <cryptopp/hex.h>
#include <cryptopp/osrng.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;

// Функция для шифрования AES-128
void AES_Encrypt(const string& plaintext, const byte* key, const byte* iv, string& ciphertext) {
    try {
        CBC_Mode<AES>::Encryption encryptor;
        encryptor.SetKeyWithIV(key, AES::DEFAULT_KEYLENGTH, iv);

        StringSource(plaintext, true,
            new StreamTransformationFilter(encryptor,
                new StringSink(ciphertext)
            )
        );
    }
    catch (const Exception& e) {
        cerr << "AES Encryption error: " << e.what() << endl;
        exit(1);
    }
}

// Функция для дешифрования AES-128
void AES_Decrypt(const string& ciphertext, const byte* key, const byte* iv, string& decrypted) {
    try {
        CBC_Mode<AES>::Decryption decryptor;
        decryptor.SetKeyWithIV(key, AES::DEFAULT_KEYLENGTH, iv);

        StringSource(ciphertext, true,
            new StreamTransformationFilter(decryptor,
                new StringSink(decrypted)
            )
        );
    }
    catch (const Exception& e) {
        cerr << "AES Decryption error: " << e.what() << endl;
        exit(1);
    }
}

// Функция для вычисления SHA-256 хеша
void ComputeSHA256(const string& message, string& digest) {
    try {
        SHA256 hash;
        StringSource(message, true,
            new HashFilter(hash,
                new HexEncoder(
                    new StringSink(digest)
                )
            )
        );
    }
    catch (const Exception& e) {
        cerr << "SHA-256 error: " << e.what() << endl;
        exit(1);
    }
}

// Функция для проверки целостности данных
bool VerifyIntegrity(const string& message, const string& storedHash) {
    string newHash;
    ComputeSHA256(message, newHash);
    return newHash == storedHash;
}

int main() {
    // Исходное сообщение
    const string message = "Адамович";

    // 1. Генерация ключей для AES
    AutoSeededRandomPool prng;
    byte key[AES::DEFAULT_KEYLENGTH]; // 128 бит
    byte iv[AES::BLOCKSIZE];

    prng.GenerateBlock(key, sizeof(key));
    prng.GenerateBlock(iv, sizeof(iv));

    // 2. Шифрование сообщения
    string ciphertext;
    AES_Encrypt(message, key, iv, ciphertext);

    // 3. Дешифрование сообщения
    string decrypted;
    AES_Decrypt(ciphertext, key, iv, decrypted);

    // 4. Вычисление хеша SHA-256
    string hash;
    ComputeSHA256(message, hash);

    // 5. Проверка целостности данных
    bool isVerified1 = VerifyIntegrity(message, hash);
    bool isVerified2 = VerifyIntegrity("Адамович1", hash); // Измененное сообщение

    // 6. Сохранение данных в файлы
    ofstream("original.txt") << message;
    ofstream("encrypted.aes", ios::binary) << ciphertext;
    ofstream("decrypted.txt") << decrypted;

    // Сохраняем ключ и IV в hex-формате
    string keyHex, ivHex;
    StringSource(key, sizeof(key), true,
        new HexEncoder(
            new StringSink(keyHex)
        )
    );
    StringSource(iv, sizeof(iv), true,
        new HexEncoder(
            new StringSink(ivHex)
        )
    );

    ofstream("aes_key.txt") << keyHex;
    ofstream("aes_iv.txt") << ivHex;
    ofstream("hash.sha256") << hash;

    // 7. Вывод результатов
    cout << "=== AES Encryption/Decryption ===" << endl;
    cout << "Original:  " << message << endl;
    cout << "Encrypted: " << ciphertext.size() << " bytes" << endl;
    cout << "Decrypted: " << decrypted << endl;

    cout << "\n=== SHA-256 Hash ===" << endl;
    cout << "Message: " << message << endl;
    cout << "Hash:    " << hash << endl;

    cout << "\n=== Integrity Check ===" << endl;
    cout << "Original message verified: " << (isVerified1 ? "true" : "false") << endl;
    cout << "Changed message verified:  " << (isVerified2 ? "true" : "false") << endl;

    return 0;
}