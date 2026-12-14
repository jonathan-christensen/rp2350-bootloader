#pragma once
#include <Arduino.h>
#include <EEPROM.h>
#include <string>
#include <array>

// Kept in flash (EEPROM emulation): id, name, the application size and SHA-256
// and the two keys (Security/Security.h). recovery lives in RAM and starts
// from its default on every boot.
//
// id, name and the keys come from the build (ID, NAME, SIGNING_PUBLIC_KEY,
// NODE_PRIVATE_KEY in platformio.ini) only when the stored settings are blank
// or an older VERSION. After that the stored values win; a tester can re-key
// a board (UDS.cpp, DIDs 0xFD02 and 0xFD03).
class BootloaderSettings {
public:
    static constexpr int NAME_LENGTH = 16;
    static constexpr int SHA256_SIZE = 32;
    static constexpr int KEY_SIZE = 32;
    using SHA256 = std::array<uint8_t, SHA256_SIZE>;
    using Key = std::array<uint8_t, KEY_SIZE>;

    static constexpr uint32_t MAGIC   = 0xD8EF5197;
    // 1-3: id, name, recovery, applicationSize, sha256 (+ secAccessKey from 2)
    // 4:   sha256, secAccessKey (secret from a hex key file)
    // 5:   same layout; bumped once so boards pick up the plain-text build secret
    // 6:   id, name, sha256, secAccessKey
    // 7:   id, name, applicationSize, sha256, secAccessKey
    // 8:   id, name, applicationSize, sha256, signingKey, nodeKey
    static constexpr uint16_t VERSION = 8;

    // Persistent part
    struct Data {
        uint32_t magic = 0;
        uint16_t version = 0;
        uint32_t id = 0;
        char name[NAME_LENGTH] = {0}; // not NUL-terminated when exactly NAME_LENGTH chars
        uint32_t applicationSize = 0; // 0 = no application
        SHA256 sha256 = {0};
        Key signingKey = {0};         // Ed25519 public key: unlocks, images, re-keys
        Key nodeKey = {0};            // X25519 private key: downloads are encrypted to it
    };

    BootloaderSettings(uint32_t _id, std::string _name, uint32_t _eepromAddr = 0);

    void begin();
    void reset();
    uint32_t size();

    uint32_t getId();
    std::string getName();

    void setApplicationSize(uint32_t size);
    uint32_t getApplicationSize();

    void setApplicationSHA256(const SHA256& sha256);
    SHA256 getApplicationSHA256();

    void setRecovery(bool state);
    bool isRecovery();

    // Keys. Policy (re-key only signed, when unlocked) is in UDS.cpp.
    Key  getSigningKey();
    void setSigningKey(const Key& key);
    Key  getNodeKey();
    void setNodeKey(const Key& key);

private:
    void save();
    void applyDefaults();

    uint32_t address;
    Data data;

    // Build values, used by applyDefaults()
    uint32_t defaultId;
    std::string defaultName;

    // RAM only
    bool recovery = true;
};
