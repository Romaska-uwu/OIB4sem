using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Linq;

class CryptoApp
{
    static void Main()
    {
        string lastName = "Адамович";
        string encryptedFile = "D:\\encrypted.dat";
        string keyFile = "D:\\aes_key.dat";
        string hashFile = "D:\\hash_sha256.txt";
        string signatureFile = "D:\\signature.dat";

        // Генерация ключа AES-128
        byte[] aesKey = GenerateAESKey();
        File.WriteAllBytes(keyFile, aesKey);

        // Шифрование фамилии
        byte[] encryptedData = EncryptAES(lastName, aesKey);
        File.WriteAllBytes(encryptedFile, encryptedData);
        Console.WriteLine("Фамилия зашифрована и сохранена в файл.");

        // Дешифрование фамилии
        string decryptedLastName = DecryptAES(encryptedData, aesKey);
        Console.WriteLine($"Дешифрованное значение: {decryptedLastName}");

        // Хеширование SHA-256
        string hash = ComputeSHA256(lastName);
        File.WriteAllText(hashFile, hash);
        Console.WriteLine("Хеш фамилии сохранен.");
        Console.WriteLine($"Хеш (SHA-256): {hash}");

        // Подпись хеша
        byte[] signature = SignData(hash, aesKey);
        File.WriteAllBytes(signatureFile, signature);
        Console.WriteLine("Подпись хеша сохранена.");
        Console.WriteLine($"Подпись: {BitConverter.ToString(signature).Replace(" - ", "").ToLower()}");

        // Проверка подписи
        bool isSignatureValid = VerifySignature(hash, signature, aesKey);
        Console.WriteLine($"Подпись хеша действительна: {isSignatureValid}");

        // Изменение хеша для демонстрации
        string tamperedHash = hash + "tampered";
        bool isTamperedValid = VerifySignature(tamperedHash, signature, aesKey);
        Console.WriteLine($"Подпись измененного хеша действительна: {isTamperedValid}");
    }

    static byte[] GenerateAESKey()
    {
        using (Aes aes = Aes.Create())
        {
            aes.KeySize = 128;
            aes.GenerateKey();
            return aes.Key;
        }
    }

    static byte[] EncryptAES(string plainText, byte[] key)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = key;
            aes.GenerateIV();
            using (MemoryStream ms = new MemoryStream())
            {
                ms.Write(aes.IV, 0, aes.IV.Length);
                using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    byte[] inputBytes = Encoding.UTF8.GetBytes(plainText);
                    cs.Write(inputBytes, 0, inputBytes.Length);
                    cs.FlushFinalBlock();
                }
                return ms.ToArray();
            }
        }
    }

    static string DecryptAES(byte[] encryptedData, byte[] key)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = key;
            byte[] iv = new byte[16];
            Array.Copy(encryptedData, iv, iv.Length);
            aes.IV = iv;

            using (MemoryStream ms = new MemoryStream(encryptedData, iv.Length, encryptedData.Length - iv.Length))
                using (CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
                using (StreamReader reader = new StreamReader(cs))
            {
                return reader.ReadToEnd();
            }
        }
    }

    static string ComputeSHA256(string input)
    {
        using (SHA256 sha256 = SHA256.Create())
        {
            byte[] hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(input));
            return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
        }
    }

    static byte[] SignData(string data, byte[] key)
    {
        using (var hmac = new HMACSHA256(key))
        {
            return hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
        }
    }

    static bool VerifySignature(string data, byte[] signature, byte[] key)
    {
        byte[] computedSignature = SignData(data, key);
        return computedSignature.SequenceEqual(signature);
    }
}