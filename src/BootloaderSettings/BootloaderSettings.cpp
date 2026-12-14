#include "BootloaderSettings.h"
#include <cstring>

using namespace std;

// ---------------------------------------------------------------------------
// Build-time default keys, 64 hex digits each, in platformio.ini:
//   -D SIGNING_PUBLIC_KEY=\"...\"   canflash.py --gen-key prints it
//   -D NODE_PRIVATE_KEY=\"...\"     canflash.py --gen-node-key prints it
// ---------------------------------------------------------------------------
#ifndef SIGNING_PUBLIC_KEY
  #error "SIGNING_PUBLIC_KEY must be defined in platformio.ini: run canflash.py --gen-key signing_key.pem"
#endif
#ifndef NODE_PRIVATE_KEY
  #error "NODE_PRIVATE_KEY must be defined in platformio.ini: run canflash.py --gen-node-key node_key.pem"
#endif

namespace {

constexpr int hexDigit(char c) {
    return c >= '0' && c <= '9' ? c - '0'
         : c >= 'a' && c <= 'f' ? c - 'a' + 10
         : c >= 'A' && c <= 'F' ? c - 'A' + 10
         : -1;
}

constexpr bool isHexKey(const char *s, size_t len) {
    if (len != 2 * BootloaderSettings::KEY_SIZE) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (hexDigit(s[i]) < 0) {
            return false;
        }
    }
    return true;
}

constexpr BootloaderSettings::Key keyFromHex(const char *s) {
    BootloaderSettings::Key key = {0};
    for (size_t i = 0; i < key.size(); i++) {
        key[i] = (uint8_t)(hexDigit(s[2 * i]) << 4 | hexDigit(s[2 * i + 1]));
    }
    return key;
}

static_assert(isHexKey(SIGNING_PUBLIC_KEY, sizeof(SIGNING_PUBLIC_KEY) - 1),
              "SIGNING_PUBLIC_KEY must be 64 hex digits (a raw Ed25519 public key)");
static_assert(isHexKey(NODE_PRIVATE_KEY, sizeof(NODE_PRIVATE_KEY) - 1),
              "NODE_PRIVATE_KEY must be 64 hex digits (a raw X25519 private key)");

constexpr BootloaderSettings::Key DEFAULT_SIGNING_KEY = keyFromHex(SIGNING_PUBLIC_KEY);
constexpr BootloaderSettings::Key DEFAULT_NODE_KEY = keyFromHex(NODE_PRIVATE_KEY);

} // namespace

BootloaderSettings::BootloaderSettings(uint32_t _id, string _name, uint32_t _eepromAddr) : address(_eepromAddr), defaultId(_id), defaultName(_name) {
    if (defaultName.size() > NAME_LENGTH) {
        defaultName.resize(NAME_LENGTH);
    }
}

void BootloaderSettings::begin() {
    EEPROM.begin(4096);
    EEPROM.get(address, data);

    // Blank, corrupt or an older layout: start over with the build's id, name
    // and keys. The stored hash is then unknown until the next download.
    if (data.magic != MAGIC || data.version != VERSION) {
        applyDefaults();
        save();
    }
}

void BootloaderSettings::applyDefaults() {
    data = Data();
    data.magic = MAGIC;
    data.version = VERSION;
    data.id = defaultId;
    strncpy(data.name, defaultName.c_str(), NAME_LENGTH);
    data.signingKey = DEFAULT_SIGNING_KEY;
    data.nodeKey = DEFAULT_NODE_KEY;
}

// A settings reset goes back to the build's id and name but keeps the keys:
// falling back to the build defaults would undo a re-key without a signature.
void BootloaderSettings::reset() {
    Key signingKey = data.signingKey;
    Key nodeKey = data.nodeKey;
    applyDefaults();
    data.signingKey = signingKey;
    data.nodeKey = nodeKey;
    nodeKey.fill(0);
    save();
    recovery = true;
}

uint32_t BootloaderSettings::size() {
    return sizeof(data);
}

uint32_t BootloaderSettings::getId() {
    return data.id;
}

std::string BootloaderSettings::getName() {
    return std::string(data.name, strnlen(data.name, NAME_LENGTH));
}

void BootloaderSettings::setApplicationSize(uint32_t size) {
    data.applicationSize = size;
    save();
}

uint32_t BootloaderSettings::getApplicationSize() {
    return data.applicationSize;
}

void BootloaderSettings::setApplicationSHA256(const SHA256& sha256) {
    data.sha256 = sha256;
    save();
}

BootloaderSettings::SHA256 BootloaderSettings::getApplicationSHA256() {
    return data.sha256;
}

void BootloaderSettings::setRecovery(bool state) {
    recovery = state;
}

bool BootloaderSettings::isRecovery() {
    return recovery;
}

BootloaderSettings::Key BootloaderSettings::getSigningKey() {
    return data.signingKey;
}

void BootloaderSettings::setSigningKey(const Key& key) {
    data.signingKey = key;
    save();
}

BootloaderSettings::Key BootloaderSettings::getNodeKey() {
    return data.nodeKey;
}

void BootloaderSettings::setNodeKey(const Key& key) {
    data.nodeKey = key;
    save();
}

void BootloaderSettings::save() {
    EEPROM.put(address, data);
    EEPROM.commit();
}
