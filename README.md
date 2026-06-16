# digital-signature-fim-tool🔐

A Python-based file integrity monitoring tool using **RSA digital signatures** and **SHA-256 hashing**.

---

## 📌 Overview

This project is a simple but powerful **File Integrity Monitoring (FIM)** tool.

It ensures that files have not been modified by verifying their integrity using:

* SHA-256 hashing
* RSA digital signatures (public/private key cryptography)

Even if an attacker modifies the file content, the tool can detect unauthorized changes.

---

## ⚙️ Features

* Generate RSA key pairs (2048-bit)
* Create digital signatures for files
* Verify file integrity using public key
* Detect unauthorized file modifications
* Works on any text/binary file
* Simple CLI-based interface

---

## 🧠 How It Works

1. A SHA-256 hash is generated from the file content
2. The hash is signed using a **private RSA key**
3. The signature is saved locally
4. Later, the file is re-hashed and verified using the **public key**
5. If anything changes → verification fails

---

## 🚀 Usage

### 1. Generate keys (run once)

```bash id="g1k8r2"
python secure_monitor.py generate-keys
```

---

### 2. Save file signature (baseline)

```bash id="x8m2p9"
python secure_monitor.py save config.txt
```

---

### 3. Check file integrity

```bash id="v9q3s1"
python secure_monitor.py check config.txt
```

---

## 📂 Example

```
config.txt        → original file
config.txt.sig    → signature file
```

---

## ⚠️ Important Notes

* Private key must be kept secure
* If `.sig` file is modified or deleted → integrity check fails
* This tool is for **educational purposes**

---

## 🛠 Technologies Used

* Python 3
* hashlib (SHA-256)
* cryptography (RSA, PSS signatures)

---

## 📚 Security Concept Covered

* Hashing (SHA-256)
* Public Key Cryptography (RSA)
* Digital Signatures
* File Integrity Monitoring (FIM)
* Basic Blue Team concepts

---

## 📈 Future Improvements

* Directory monitoring (recursive scan)
* Real-time file watcher
* JSON-based manifest storage
* Alerting system (email / log system)
* Linux daemon version

---

## 🧑‍💻 Author

Built as a cybersecurity learning project to understand how real-world integrity systems work.
