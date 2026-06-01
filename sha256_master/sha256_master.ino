/*
 * SHA256 Mining Cluster Master for ESP8266
 * 
 * Features:
 * - Stratum v1 protocol client (Bitcoin/DigiByte/etc)
 * - I2C master for slave coordination
 * - Web configuration interface
 * - OLED display support
 * - Remote monitoring via MQTT (optional)
 * 
 * Pools tested:
 * - public-pool.io:21496 (Bitcoin solo)
 * - solo.ckpool.org:3333 (Bitcoin solo)  
 * - dgb.solomining.io:3333 (DigiByte SHA256)
 */

#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <WiFiClient.h>
#include <Wire.h>
#include <ArduinoJson.h>
#include <EEPROM.h>
#include <vector>
#include <algorithm>

// Optional OLED display
#define USE_OLED 1
#if USE_OLED
#include <U8g2lib.h>
U8G2_SSD1306_128X64_NONAME_F_SW_I2C u8g2(U8G2_R0, 14, 12, U8X8_PIN_NONE);
void triggerShareFlash();  // Forward declaration
void initParticles();      // Forward declaration
void spawnExplosion();     // Forward declaration
#endif

// ============== DEFAULT CONFIGURATION ==============
struct Config {
    char ssid[32];
    char password[64];
    char poolHost[64];
    uint16_t poolPort;
    char btcAddress[64];
    char workerName[32];
    char workerPass[32];
    uint8_t slaveAddresses[16];
    uint8_t numSlaves;
    uint32_t magic;  // 0xDEADBEEF = valid config
};

// *** Replace YOUR_WIFI_SSID and YOUR_WIFI_PASSWORD before flashing. ***
// All other settings (pool host, wallet address, slave list) can be changed at runtime
// via the web UI at http://<device-ip>/config. Settings are saved to EEPROM.
Config config = {
    "YOUR_WIFI_SSID",                  // ssid    <-- CHANGE THIS
    "YOUR_WIFI_PASSWORD",              // password <-- CHANGE THIS
    "public-pool.io",                  // poolHost - Original NerdMiner pool (most compatible)
    3333,                              // poolPort
    "YOUR_BTC_ADDRESS",                // btcAddress
    "ESP32Cluster",                    // workerName
    "x",                               // workerPass
    {0x08, 0x09, 0x0A, 0x0B},         // slaveAddresses
    4,                                 // numSlaves
    0                                  // magic (will be set on save)
};

// ============== PROTOCOL CONSTANTS ==============
#define CMD_NEW_JOB     0x01
#define CMD_STOP        0x02
#define CMD_STATUS      0x03
#define CMD_SET_RANGE   0x04

#define RESP_READY      0x00
#define RESP_BUSY       0x01
#define RESP_FOUND      0x02
#define RESP_EXHAUSTED  0x03

// Attention line - signals slaves to pause and prepare for I2C read
#define ATTENTION_PIN   15  // D8 on ESP8266

// ============== STRATUM STATE ==============
struct StratumJob {
    String jobId;
    String prevHash;        // 32 bytes hex (64 chars)
    String coinbase1;       // Variable length hex
    String coinbase2;       // Variable length hex
    String merkleRoot;      // Computed from coinbase + branches
    String version;         // 4 bytes hex (8 chars)
    String nbits;           // 4 bytes hex (8 chars) - difficulty
    String ntime;           // 4 bytes hex (8 chars) - timestamp
    String extraNonce2;     // The extraNonce2 used for THIS job
    bool cleanJobs;
    uint32_t jobIdNum;      // Internal job counter
    
    uint8_t target[32];     // Share target (from pool difficulty)
    uint8_t header[80];     // Built block header
    bool valid;
};

StratumJob currentJob;
String extraNonce1 = "";
int extraNonce2Size = 4;
uint32_t extraNonce2Counter = 0;
double poolDifficulty = 0.00005;  // Default very low difficulty for NerdMiner pools

WiFiClient stratumClient;
ESP8266WebServer webServer(80);

// ============== CLUSTER STATE ==============
struct SlaveState {
    uint8_t address;
    uint8_t status;
    uint32_t hashrate;
    uint32_t smoothedHashrate;  // Smoothed/filtered hashrate for display
    uint32_t nonceStart;
    uint32_t nonceEnd;
    uint32_t lastJobId;
    unsigned long lastPoll;
    bool online;
    uint32_t lastSubmittedNonce;  // Track last nonce to prevent duplicates
    uint32_t lastSubmittedJobId;  // Job ID of last submission
};

SlaveState slaves[16];
uint32_t totalHashrate = 0;
uint32_t sharesFound = 0;
uint32_t sharesAccepted = 0;
uint32_t sharesRejected = 0;

// Pool share difficulty (set by mining.set_difficulty)
uint8_t shareTarget[32];  // Target for finding shares (easier than network)

// Stratum message ID tracking
uint32_t stratumId = 1;
uint32_t subscribeId = 0;
uint32_t authorizeId = 0;
std::vector<uint32_t> submitIds;  // Track pending share submissions

// ============== HELPER FUNCTIONS ==============

// Convert hex string to byte array
void hexToBytes(const String& hex, uint8_t* bytes, int len) {
    for(int i = 0; i < len && i*2 < hex.length(); i++) {
        String byteStr = hex.substring(i*2, i*2+2);
        bytes[i] = strtoul(byteStr.c_str(), NULL, 16);
    }
}

// Convert byte array to hex string
String bytesToHex(const uint8_t* bytes, int len) {
    String result = "";
    for(int i = 0; i < len; i++) {
        if(bytes[i] < 16) result += "0";
        result += String(bytes[i], HEX);
    }
    return result;
}

// Reverse byte order of hex string (for Bitcoin endianness)
String reverseHex(const String& hex) {
    String result = "";
    for(int i = hex.length() - 2; i >= 0; i -= 2) {
        result += hex.substring(i, i + 2);
    }
    return result;
}

// Compute target from nbits (compact difficulty)
void nbitsToTarget(const String& nbits, uint8_t* target) {
    memset(target, 0, 32);
    
    uint32_t bits = strtoul(nbits.c_str(), NULL, 16);
    uint8_t exponent = (bits >> 24) & 0xFF;
    uint32_t mantissa = bits & 0x00FFFFFF;
    
    // Target = mantissa * 2^(8*(exponent-3))
    int shift = exponent - 3;
    
    if(shift >= 0 && shift <= 29) {
        target[32 - shift - 3] = (mantissa >> 16) & 0xFF;
        target[32 - shift - 2] = (mantissa >> 8) & 0xFF;
        target[32 - shift - 1] = mantissa & 0xFF;
    }
}

// Compute share target from pool difficulty
// For pool difficulty (pdiff), base target at diff 1 is:
// 0x00000000FFFF0000000000000000000000000000000000000000000000000000
// target = base_target / difficulty
void difficultyToTarget(double diff, uint8_t* target) {
    memset(target, 0, 32);
    
    if(diff <= 0) diff = 1;
    
    // PDIFF formula: target = 0xFFFF0000... / difficulty
    // At diff 1: target has 0xFFFF at bytes 4-5, 0x0000 at bytes 6-7
    // At diff < 1: target gets LARGER (easier), values shift into earlier bytes
    // At diff > 1: target gets SMALLER (harder)
    
    // Use 64-bit arithmetic for precision with very low difficulties
    // 0xFFFF0000 = 4294901760
    double base = 4294901760.0;  // 0xFFFF0000 (32-bit pdiff base)
    double scaled = base / diff;
    
    if(diff < 0.00001) {
        // Extremely low difficulty - almost any hash passes
        target[0] = 0x00;
        target[1] = 0x00;
        memset(target + 2, 0xFF, 30);
        Serial.println("Using super-easy target (diff < 0.00001)");
    } else if(diff < 1.0) {
        // For diff < 1, target > 0xFFFF0000 (easier)
        // scaled = 0xFFFF0000 / diff
        // For diff 0.00015: scaled ≈ 28,632,678,400,000 = 0x1A0A_90A8_0000
        // For diff 0.001: scaled ≈ 4,294,901,760,000 = 0x3E7_FC18_0000
        
        uint64_t val64 = (uint64_t)scaled;
        
        // Find where to place the bytes - count leading zeros
        int shift = 0;
        uint64_t temp = val64;
        while(temp >= 0x100000000ULL && shift < 4) {
            temp >>= 8;
            shift++;
        }
        
        // For diff 0.00015: val64 ≈ 0x1A0A_90A8_0000, shift = 2
        // Result: bytes 2-7 get the value
        int startByte = 4 - shift;
        if(startByte < 0) startByte = 0;
        
        // Extract 6 bytes from the 64-bit value (big-endian)
        for(int i = 0; i < 6 && (startByte + i) < 32; i++) {
            int byteShift = (5 - i) * 8;
            target[startByte + i] = (val64 >> byteShift) & 0xFF;
        }
        
        // Fill remaining bytes with 0xFF for slightly easier matching
        // (matches pool behavior for fractional difficulties)
        memset(target + startByte + 6, 0x00, 32 - startByte - 6);
        
        Serial.printf("Using calculated target (diff %.8f, shift=%d)\n", diff, shift);
    } else {
        // Standard difficulty 1 or higher
        // target = 0xFFFF0000 / diff, result fits in 32 bits, place at bytes 4-7
        uint32_t val = (uint32_t)scaled;
        target[4] = (val >> 24) & 0xFF;
        target[5] = (val >> 16) & 0xFF;
        target[6] = (val >> 8) & 0xFF;
        target[7] = val & 0xFF;
        Serial.println("Using standard target (diff >= 1)");
    }
    
    Serial.printf("Pool difficulty: %.8f\n", diff);
    Serial.print("Share target: ");
    Serial.println(bytesToHex(target, 32));
}

// Simple SHA256 for coinbase hash (single, not double)
void sha256(const uint8_t* data, size_t len, uint8_t* hash);  // Forward declaration

// Build merkle root from coinbase and merkle branches
String buildMerkleRoot(const String& coinbaseHash, JsonArray& branches) {
    String current = coinbaseHash;
    
    Serial.println("=== MERKLE ROOT DEBUG ===");
    Serial.println("Coinbase hash: " + current);
    
    int step = 0;
    for(JsonVariant branch : branches) {
        String branchHex = branch.as<String>();
        Serial.printf("Step %d: branch = %s\n", step, branchHex.c_str());
        
        // Concatenate and double-SHA256
        uint8_t concat[64];
        hexToBytes(current, concat, 32);
        hexToBytes(branchHex, concat + 32, 32);
        
        Serial.print("  concat: ");
        Serial.println(bytesToHex(concat, 64));
        
        uint8_t hash[32];
        // Double SHA256
        uint8_t temp[32];
        sha256(concat, 64, temp);
        sha256(temp, 32, hash);
        
        current = bytesToHex(hash, 32);
        Serial.println("  result: " + current);
        step++;
    }
    
    Serial.println("Final merkle root: " + current);
    Serial.println("=========================");
    
    return current;
}

// Use BearSSL for SHA256 (built into ESP8266 core)
#include <bearssl/bearssl_hash.h>

void sha256(const uint8_t* data, size_t len, uint8_t* hash) {
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, data, len);
    br_sha256_out(&ctx, hash);
}

// ============== STRATUM PROTOCOL ==============

bool stratumSend(const String& json) {
    if(!stratumClient.connected()) return false;
    
    Serial.println("TX: " + json);
    stratumClient.print(json + "\n");
    return true;
}

// Request ultra-low difficulty for NerdMiner-style mining
void stratumSuggestDifficulty() {
    StaticJsonDocument<256> doc;
    doc["id"] = stratumId++;
    doc["method"] = "mining.suggest_difficulty";
    JsonArray params = doc.createNestedArray("params");
    params.add(0.00015);  // NerdMiner's DEFAULT_DIFFICULTY
    
    String json;
    serializeJson(doc, json);
    stratumSend(json);
}

void stratumSubscribe() {
    StaticJsonDocument<256> doc;
    subscribeId = stratumId++;  // Track this ID
    doc["id"] = subscribeId;
    doc["method"] = "mining.subscribe";
    JsonArray params = doc.createNestedArray("params");
    // Identify EXACTLY like NerdMiner does - with version string!
    params.add("NerdMinerV2/2.5.0");
    
    String json;
    serializeJson(doc, json);
    stratumSend(json);
}

void stratumAuthorize() {
    StaticJsonDocument<256> doc;
    authorizeId = stratumId++;  // Track this ID
    doc["id"] = authorizeId;
    doc["method"] = "mining.authorize";
    JsonArray params = doc.createNestedArray("params");
    params.add(String(config.btcAddress) + "." + String(config.workerName));
    params.add(config.workerPass);
    
    String json;
    serializeJson(doc, json);
    stratumSend(json);
}

void stratumSubmit(const String& jobId, uint32_t nonce, const String& extraNonce2) {
    StaticJsonDocument<512> doc;
    uint32_t submitId = stratumId++;
    submitIds.push_back(submitId);  // Track this as a share submission
    doc["id"] = submitId;
    doc["method"] = "mining.submit";
    JsonArray params = doc.createNestedArray("params");
    params.add(String(config.btcAddress) + "." + String(config.workerName));
    params.add(jobId);
    params.add(extraNonce2);
    params.add(currentJob.ntime);
    
    // Nonce as 8-char hex VALUE (big-endian format)
    char nonceHex[9];
    snprintf(nonceHex, 9, "%08x", nonce);
    params.add(String(nonceHex));
    
    String json;
    serializeJson(doc, json);
    stratumSend(json);
}

void handleStratumNotify(JsonArray& params) {
    if(params.size() < 9) return;
    
    currentJob.jobId = params[0].as<String>();
    currentJob.prevHash = params[1].as<String>();
    currentJob.coinbase1 = params[2].as<String>();
    currentJob.coinbase2 = params[3].as<String>();
    // params[4] is merkle_branch array
    currentJob.version = params[5].as<String>();
    currentJob.nbits = params[6].as<String>();
    currentJob.ntime = params[7].as<String>();
    currentJob.cleanJobs = params[8].as<bool>();
    currentJob.jobIdNum++;
    
    // Debug: Print raw notify parameters
    Serial.println("\n=== RAW NOTIFY PARAMS ===");
    Serial.println("prevHash: " + currentJob.prevHash);
    Serial.println("version: " + currentJob.version);
    Serial.println("nbits: " + currentJob.nbits);
    Serial.println("ntime: " + currentJob.ntime);
    Serial.println("=========================");
    
    // Generate extraNonce2 in LITTLE-ENDIAN byte order (like NerdMiner)
    // Note: extraNonce2Counter is 32-bit, but extraNonce2Size may be 8 bytes
    // Bytes beyond the 32-bit counter must be zero!
    extraNonce2Counter++;
    char extraNonce2[17] = {0};  // Zero-initialize!
    for(int i = 0; i < extraNonce2Size; i++) {
        uint8_t byte = (i < 4) ? ((extraNonce2Counter >> (8 * i)) & 0xFF) : 0;
        snprintf(extraNonce2 + (i * 2), 3, "%02x", byte);
    }
    String extraNonce2Str = String(extraNonce2);
    currentJob.extraNonce2 = extraNonce2Str;  // Store with job for later submission
    
    // Build coinbase transaction
    String coinbase = currentJob.coinbase1 + extraNonce1 + extraNonce2Str + currentJob.coinbase2;
    
    Serial.println("=== COINBASE DEBUG ===");
    Serial.println("extraNonce1: " + extraNonce1);
    Serial.println("extraNonce2: " + extraNonce2Str);
    Serial.println("coinbase1: " + currentJob.coinbase1);
    Serial.println("coinbase2: " + currentJob.coinbase2);
    Serial.println("Full coinbase: " + coinbase);
    Serial.printf("Coinbase length: %d bytes\n", coinbase.length() / 2);
    
    // Hash coinbase (double SHA256)
    uint8_t coinbaseBytes[256];
    int coinbaseLen = coinbase.length() / 2;
    hexToBytes(coinbase, coinbaseBytes, coinbaseLen);
    
    uint8_t coinbaseHash[32];
    uint8_t temp[32];
    sha256(coinbaseBytes, coinbaseLen, temp);
    sha256(temp, 32, coinbaseHash);
    
    Serial.println("Coinbase hash: " + bytesToHex(coinbaseHash, 32));
    
    // Build merkle root using RAW coinbase hash (NOT reversed)
    // The pool uses raw coinbase hash for merkle computation
    JsonArray branches = params[4].as<JsonArray>();
    String merkleRoot = buildMerkleRoot(bytesToHex(coinbaseHash, 32), branches);
    currentJob.merkleRoot = merkleRoot;
    
    // Compute target from nbits
    nbitsToTarget(currentJob.nbits, currentJob.target);
    
    // Build 80-byte block header
    // Version (4 bytes, little-endian) - full reversal
    hexToBytes(reverseHex(currentJob.version), currentJob.header, 4);
    
    // Previous hash (32 bytes) - 4-BYTE WORD SWAP pattern
    // Each 4-byte word has its bytes reversed, but words stay in order
    // "aabbccdd eeffgghh" becomes "ddccbbaa hhggffee"
    uint8_t prevHashBytes[32];
    hexToBytes(currentJob.prevHash, prevHashBytes, 32);
    for(int i = 0; i < 32; i += 4) {
        currentJob.header[4 + i + 0] = prevHashBytes[i + 3];
        currentJob.header[4 + i + 1] = prevHashBytes[i + 2];
        currentJob.header[4 + i + 2] = prevHashBytes[i + 1];
        currentJob.header[4 + i + 3] = prevHashBytes[i + 0];
    }
    
    Serial.print("PrevHash (raw): ");
    Serial.println(bytesToHex(prevHashBytes, 32));
    Serial.print("PrevHash (in header): ");
    Serial.println(bytesToHex(currentJob.header + 4, 32));
    
    // Merkle root (32 bytes) - NO REVERSAL (matches NerdMiner implementation)
    // The merkle root from SHA256d goes directly into header as-is
    uint8_t merkleBytes[32];
    hexToBytes(currentJob.merkleRoot, merkleBytes, 32);
    memcpy(currentJob.header + 36, merkleBytes, 32);  // Direct copy, no reversal!
    
    Serial.println("Merkle root (computed): " + currentJob.merkleRoot);
    Serial.print("Merkle in header (same): ");
    Serial.println(bytesToHex(currentJob.header + 36, 32));
    
    // Time (4 bytes, little-endian) - full reversal
    hexToBytes(reverseHex(currentJob.ntime), currentJob.header + 68, 4);
    
    // Bits (4 bytes, little-endian) - full reversal
    hexToBytes(reverseHex(currentJob.nbits), currentJob.header + 72, 4);
    
    // Nonce placeholder (4 bytes) - will be set by slaves
    memset(currentJob.header + 76, 0, 4);
    
    currentJob.valid = true;
    
    Serial.println("*** NEW JOB RECEIVED ***");
    Serial.println("Job ID: " + currentJob.jobId);
    Serial.println("Version: " + currentJob.version);
    Serial.println("nBits: " + currentJob.nbits);
    Serial.println("nTime: " + currentJob.ntime);
    Serial.println("Network Target: " + bytesToHex(currentJob.target, 32));
    Serial.println("Share Target: " + bytesToHex(shareTarget, 32));
    Serial.print("Header (80 bytes): ");
    Serial.println(bytesToHex(currentJob.header, 80));
    
    // Distribute to slaves
    distributeWork();
}

void handleStratumSetDifficulty(JsonArray& params) {
    if(params.size() < 1) return;
    poolDifficulty = params[0].as<double>();
    Serial.printf("\n*** POOL SET DIFFICULTY: %.8f ***\n", poolDifficulty);
    
    // Compute share target from pool difficulty
    difficultyToTarget(poolDifficulty, shareTarget);
    
    // Recalculate expected time to find share
    double expectedSeconds = (poolDifficulty * 4294967296.0) / 105000.0;  // Assuming ~105 kH/s
    Serial.printf("Expected time per share at 105 kH/s: %.1f seconds\n", expectedSeconds);
    if(expectedSeconds > 3600) {
        Serial.printf("WARNING: That's %.1f hours per share!\n", expectedSeconds / 3600.0);
    }
}

void handleStratumResult(uint32_t id, JsonDocument& doc) {
    // Check if this is a response to a share submission
    auto it = std::find(submitIds.begin(), submitIds.end(), id);
    if(it != submitIds.end()) {
        // This is a share response
        submitIds.erase(it);
        
        bool result = doc["result"].as<bool>();
        if(result) {
            sharesAccepted++;
            Serial.println("*** Share ACCEPTED! ***");
            #if USE_OLED
            triggerShareFlash();  // Visual celebration!
            #endif
        } else {
            sharesRejected++;
            Serial.print("!!! Share REJECTED: ");
            // Print the error if present
            if(!doc["error"].isNull()) {
                JsonArray errArr = doc["error"].as<JsonArray>();
                if(errArr.size() >= 2) {
                    Serial.printf("Code %d: %s\n", errArr[0].as<int>(), errArr[1].as<const char*>());
                } else {
                    serializeJson(doc["error"], Serial);
                    Serial.println();
                }
            } else {
                Serial.println("(no error details)");
            }
        }
    } else if(id == authorizeId) {
        // This is authorize response
        bool result = doc["result"].as<bool>();
        if(result) {
            Serial.println("Worker authorized successfully");
        } else {
            Serial.println("Worker authorization FAILED!");
            if(!doc["error"].isNull()) {
                serializeJson(doc["error"], Serial);
                Serial.println();
            }
        }
    }
}

void processStratumLine(const String& line) {
    Serial.println("=== RX: " + line);
    
    StaticJsonDocument<2048> doc;
    DeserializationError error = deserializeJson(doc, line);
    if(error) {
        Serial.println("!!! JSON parse error: " + String(error.c_str()));
        return;
    }
    
    // Check if it's a result or a method call
    if(doc.containsKey("result")) {
        // Response to our request
        uint32_t id = doc["id"] | 0;
        Serial.printf(">>> Response to ID %u (subscribe=%u, authorize=%u)\n", id, subscribeId, authorizeId);
        
        // Check for error
        if(!doc["error"].isNull()) {
            Serial.println("!!! Pool returned error!");
            serializeJsonPretty(doc["error"], Serial);
            Serial.println();
        }
        
        if(id == subscribeId) {
            // This is the subscribe response
            if(doc["result"].is<JsonArray>()) {
                JsonArray result = doc["result"].as<JsonArray>();
                Serial.printf(">>> Subscribe response with %d elements\n", result.size());
                
                // Debug: print the raw result
                Serial.print("Raw result: ");
                serializeJson(result, Serial);
                Serial.println();
                
                if(result.size() >= 2) {
                    // result[0] = subscriptions array (we ignore this)
                    // result[1] = extranonce1 (hex string)
                    // result[2] = extranonce2 size (integer, in bytes)
                    extraNonce1 = result[1].as<String>();
                    extraNonce2Size = result[2].as<int>();
                    if(extraNonce2Size == 0) extraNonce2Size = 4;  // Default
                    
                    Serial.println("*** SUBSCRIBED SUCCESSFULLY! ***");
                    Serial.println("ExtraNonce1: " + extraNonce1);
                    Serial.printf("ExtraNonce2 Size: %d bytes\n", extraNonce2Size);
                }
            } else {
                Serial.println("!!! Subscribe result is not an array!");
            }
        }
        else if(doc["result"].is<bool>()) {
            handleStratumResult(id, doc);
        }
    }
    else if(doc.containsKey("method")) {
        String method = doc["method"].as<String>();
        JsonArray params = doc["params"].as<JsonArray>();
        
        if(method == "mining.notify") {
            handleStratumNotify(params);
        }
        else if(method == "mining.set_difficulty") {
            handleStratumSetDifficulty(params);
        }
    }
}

void processStratum() {
    while(stratumClient.available()) {
        String line = stratumClient.readStringUntil('\n');
        line.trim();
        if(line.length() > 0) {
            processStratumLine(line);
        }
    }
}

bool connectToPool() {
    Serial.printf("\n=== Connecting to pool ===\n");
    Serial.printf("Host: %s\n", config.poolHost);
    Serial.printf("Port: %d\n", config.poolPort);
    Serial.printf("Worker: %s.%s\n", config.btcAddress, config.workerName);
    
    if(stratumClient.connect(config.poolHost, config.poolPort)) {
        Serial.println("TCP Connected!");
        delay(100);
        
        Serial.println("Sending subscribe (as NerdMinerV2)...");
        stratumSubscribe();
        delay(500);
        
        Serial.println("Sending authorize...");
        stratumAuthorize();
        delay(200);
        
        // Request VERY low difficulty for NerdMiner-style mining
        Serial.println("Requesting low difficulty (0.0001)...");
        stratumSuggestDifficulty();
        
        Serial.println("Waiting for pool response...");
        return true;
    }
    
    Serial.println("TCP Connection failed!");
    Serial.println("Check: WiFi connected? Pool address correct? Firewall?");
    return false;
}

// ============== I2C SLAVE MANAGEMENT ==============

void distributeWork() {
    if(!currentJob.valid || config.numSlaves == 0) return;
    
    // Divide nonce space among slaves
    uint32_t rangeSize = 0xFFFFFFFF / config.numSlaves;
    
    for(int i = 0; i < config.numSlaves; i++) {
        slaves[i].nonceStart = i * rangeSize;
        slaves[i].nonceEnd = (i == config.numSlaves - 1) ? 0xFFFFFFFF : ((i + 1) * rangeSize - 1);
        slaves[i].lastJobId = currentJob.jobIdNum;
        
        // Reset duplicate tracking for new job
        slaves[i].lastSubmittedNonce = 0;
        slaves[i].lastSubmittedJobId = 0;
        
        sendJobToSlave(i);
    }
}

void sendJobToSlave(int slaveIdx) {
    // ESP8266 Wire buffer is only 128 bytes, so we send 125 bytes max
    // Slave will use default difficulty (pool diff doesn't change often)
    uint8_t packet[128];
    
    packet[0] = CMD_NEW_JOB;
    memcpy(packet + 1, currentJob.header, 80);      // 80 bytes
    memcpy(packet + 81, shareTarget, 32);           // 32 bytes (share target)
    memcpy(packet + 113, &slaves[slaveIdx].nonceStart, 4);  // 4 bytes
    memcpy(packet + 117, &slaves[slaveIdx].nonceEnd, 4);    // 4 bytes
    memcpy(packet + 121, &currentJob.jobIdNum, 4);          // 4 bytes
    // Total: 1 + 80 + 32 + 4 + 4 + 4 = 125 bytes (fits in 128 byte buffer!)
    
    Serial.printf(">>> Sending job to slave 0x%02X: nonce range 0x%08X - 0x%08X\n", 
        slaves[slaveIdx].address, slaves[slaveIdx].nonceStart, slaves[slaveIdx].nonceEnd);
    
    Wire.beginTransmission(slaves[slaveIdx].address);
    Wire.write(packet, 125);  // 125 bytes - fits in ESP8266 Wire buffer
    uint8_t error = Wire.endTransmission();
    
    if(error == 0) {
        slaves[slaveIdx].online = true;
        Serial.printf(">>> Job sent successfully to slave 0x%02X\n", slaves[slaveIdx].address);
    } else {
        slaves[slaveIdx].online = false;
        Serial.printf("!!! Slave 0x%02X offline (I2C err %d)\n", slaves[slaveIdx].address, error);
    }
}

void pollSlaves() {
    // Raise attention line - tells all slaves to pause and prepare data
    digitalWrite(ATTENTION_PIN, HIGH);
    delayMicroseconds(1500);  // Give slaves time to finish current hash and prepare
    
    for(int i = 0; i < config.numSlaves; i++) {
        // Small delay between slave polls to let bus settle
        if(i > 0) delayMicroseconds(200);
        
        // Request status from slave
        int bytesRead = Wire.requestFrom((int)slaves[i].address, 45);
        
        if(bytesRead >= 1) {
            uint8_t status = Wire.read();
            slaves[i].status = status;
            slaves[i].online = true;
            
            if(status == RESP_FOUND && bytesRead >= 45) {
                // Read share data
                uint32_t nonce;
                uint32_t hashrate;
                uint32_t jobId;
                uint8_t hash[32];
                
                Wire.readBytes((uint8_t*)&nonce, 4);
                Wire.readBytes((uint8_t*)&hashrate, 4);
                Wire.readBytes((uint8_t*)&jobId, 4);
                Wire.readBytes(hash, 32);
                
                Serial.println("\n***** SHARE FOUND! *****");
                Serial.printf("Slave: 0x%02X\n", slaves[i].address);
                Serial.printf("Nonce: 0x%08X\n", nonce);
                Serial.printf("Job ID: %u (current: %u)\n", jobId, currentJob.jobIdNum);
                
                // Check for stale share (job has changed)
                if(jobId != currentJob.jobIdNum) {
                    Serial.println("!!! STALE SHARE - Job changed, not submitting !!!");
                    Serial.println("************************\n");
                    continue;
                }
                
                // Check for duplicate share (same nonce already submitted for this job)
                if(nonce == slaves[i].lastSubmittedNonce && jobId == slaves[i].lastSubmittedJobId) {
                    Serial.println("!!! DUPLICATE SHARE - Already submitted this nonce, skipping !!!");
                    Serial.println("************************\n");
                    continue;
                }
                
                // Track this submission to prevent duplicates
                slaves[i].lastSubmittedNonce = nonce;
                slaves[i].lastSubmittedJobId = jobId;
                
                Serial.print("Hash: ");
                for(int j = 0; j < 32; j++) Serial.printf("%02x", hash[j]);
                Serial.println();
                Serial.print("Target: ");
                for(int j = 0; j < 32; j++) Serial.printf("%02x", shareTarget[j]);
                Serial.println();
                
                // Build expected header for verification
                uint8_t expectedHeader[80];
                memcpy(expectedHeader, currentJob.header, 76);
                expectedHeader[76] = (nonce) & 0xFF;
                expectedHeader[77] = (nonce >> 8) & 0xFF;
                expectedHeader[78] = (nonce >> 16) & 0xFF;
                expectedHeader[79] = (nonce >> 24) & 0xFF;
                
                // Verify hash on master side
                uint8_t temp[32], masterHash[32];
                sha256(expectedHeader, 80, temp);
                sha256(temp, 32, masterHash);
                Serial.print("Master computed hash: ");
                for(int j = 0; j < 32; j++) Serial.printf("%02x", masterHash[j]);
                Serial.println();
                
                bool hashMatch = (memcmp(hash, masterHash, 32) == 0);
                Serial.printf("Hash match: %s\n", hashMatch ? "YES" : "NO - PROBLEM!");
                
                // Print full header for Python verification
                Serial.print("Full header (80 bytes): ");
                for(int j = 0; j < 80; j++) Serial.printf("%02x", expectedHeader[j]);
                Serial.println();
                
                // Print submission parameters for debugging
                Serial.println("=== SUBMISSION DEBUG ===");
                Serial.printf("Pool job ID: %s\n", currentJob.jobId.c_str());
                Serial.printf("extraNonce1: %s\n", extraNonce1.c_str());
                Serial.printf("extraNonce2: %s\n", currentJob.extraNonce2.c_str());
                Serial.printf("ntime: %s\n", currentJob.ntime.c_str());
                Serial.printf("nonce (BE hex): %08x\n", nonce);
                Serial.println("========================");
                
                // Submit to pool using the extraNonce2 that was used for THIS job
                Serial.printf("Submitting: job=%s, nonce=0x%08X, en2=%s\n", 
                    currentJob.jobId.c_str(), nonce, currentJob.extraNonce2.c_str());
                stratumSubmit(currentJob.jobId, nonce, currentJob.extraNonce2);
                sharesFound++;
                Serial.println("************************\n");
            }
            else if(status == RESP_BUSY || status == RESP_READY) {
                // Read hashrate - need at least 4 more bytes
                if(bytesRead >= 5) {
                    uint8_t b0 = Wire.read();
                    uint8_t b1 = Wire.read();
                    uint8_t b2 = Wire.read();
                    uint8_t b3 = Wire.read();
                    uint32_t rawHashrate = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
                    
                    // Aggressive sanity check and smoothing
                    // Valid hashrate should be in plausible range for ESP32 (~20-30 kH/s)
                    bool validReading = false;
                    
                    if(rawHashrate >= 20000 && rawHashrate <= 35000) {
                        // Good reading - normal range
                        validReading = true;
                    } else if(rawHashrate == 0 && slaves[i].smoothedHashrate < 1000) {
                        // Genuine zero (slave just started or stopped)
                        validReading = true;
                    }
                    // Anything else (130, 13543, >50000) is garbage - ignore
                    
                    if(validReading) {
                        // Apply exponential moving average
                        slaves[i].smoothedHashrate = (rawHashrate * 7 + slaves[i].smoothedHashrate * 3) / 10;
                    } else if(slaves[i].smoothedHashrate > 5000) {
                        // Bad reading but we had good data - slow decay
                        slaves[i].smoothedHashrate = (slaves[i].smoothedHashrate * 15) / 16;
                    }
                    slaves[i].hashrate = rawHashrate;  // Keep raw for debugging
                }
            }
            else if(status == RESP_EXHAUSTED) {
                Serial.printf("Slave 0x%02X exhausted range\n", slaves[i].address);
            }
        } else {
            slaves[i].online = false;
        }
        
        // Drain any remaining bytes
        while(Wire.available()) Wire.read();
        
        slaves[i].lastPoll = millis();
    }
    
    // Lower attention line - slaves resume hashing
    digitalWrite(ATTENTION_PIN, LOW);
    
    // Calculate total hashrate from smoothed values
    totalHashrate = 0;
    for(int i = 0; i < config.numSlaves; i++) {
        if(slaves[i].online) {
            totalHashrate += slaves[i].smoothedHashrate;
        }
    }
    
    // Debug: print hashrates periodically (show both raw and smoothed)
    static unsigned long lastDebug = 0;
    if(millis() - lastDebug > 5000) {
        lastDebug = millis();
        Serial.printf("Hashrates: ");
        for(int i = 0; i < config.numSlaves; i++) {
            Serial.printf("0x%02X=%u ", slaves[i].address, slaves[i].smoothedHashrate);
        }
        Serial.printf("Total=%u\n", totalHashrate);
    }
}

// ============== WEB SERVER ==============

String getStatusPage() {
    String html = "<!DOCTYPE html><html><head>";
    html += "<title>SHA256 Mining Cluster</title>";
    html += "<meta http-equiv='refresh' content='5'>";
    html += "<style>body{font-family:Arial;margin:20px;background:#1a1a2e;color:#eee}";
    html += ".card{background:#16213e;padding:20px;margin:10px 0;border-radius:8px}";
    html += ".good{color:#0f0}.bad{color:#f00}.warn{color:#ff0}";
    html += "input,select{padding:8px;margin:5px;width:200px}";
    html += "button{padding:10px 20px;background:#0f4;border:none;cursor:pointer}</style></head><body>";
    
    html += "<h1>⛏️ SHA256 Mining Cluster</h1>";
    
    // Status card
    html += "<div class='card'><h2>Status</h2>";
    html += "<p>Pool: " + String(config.poolHost) + ":" + String(config.poolPort) + "</p>";
    html += "<p>Connected: " + String(stratumClient.connected() ? "<span class='good'>YES</span>" : "<span class='bad'>NO</span>") + "</p>";
    html += "<p>Total Hashrate: <b>" + String(totalHashrate / 1000.0, 2) + " kH/s</b></p>";
    html += "<p>Shares Found: " + String(sharesFound) + "</p>";
    html += "<p>Accepted: <span class='good'>" + String(sharesAccepted) + "</span> | ";
    html += "Rejected: <span class='bad'>" + String(sharesRejected) + "</span></p>";
    html += "</div>";
    
    // Slaves card
    html += "<div class='card'><h2>Slaves</h2><table border='1' style='border-collapse:collapse;width:100%'>";
    html += "<tr><th>Address</th><th>Status</th><th>Hashrate</th><th>Online</th></tr>";
    for(int i = 0; i < config.numSlaves; i++) {
        html += "<tr><td>0x" + String(slaves[i].address, HEX) + "</td>";
        html += "<td>" + String(slaves[i].status == RESP_BUSY ? "Mining" : "Ready") + "</td>";
        html += "<td>" + String(slaves[i].smoothedHashrate / 1000.0, 2) + " kH/s</td>";
        html += "<td>" + String(slaves[i].online ? "<span class='good'>✓</span>" : "<span class='bad'>✗</span>") + "</td></tr>";
    }
    html += "</table></div>";
    
    // Current job card
    html += "<div class='card'><h2>Current Job</h2>";
    if(currentJob.valid) {
        html += "<p>Job ID: " + currentJob.jobId + "</p>";
        html += "<p>NBits: " + currentJob.nbits + "</p>";
    } else {
        html += "<p class='warn'>No active job</p>";
    }
    html += "</div>";
    
    // Config link
    html += "<p><a href='/config' style='color:#0ff'>⚙️ Configuration</a></p>";
    
    html += "</body></html>";
    return html;
}

String getConfigPage() {
    String html = "<!DOCTYPE html><html><head><title>Config</title>";
    html += "<style>body{font-family:Arial;margin:20px;background:#1a1a2e;color:#eee}";
    html += "input{padding:8px;margin:5px;width:300px;background:#223;color:#fff;border:1px solid #555}";
    html += "button{padding:10px 20px;background:#0f4;border:none;cursor:pointer;margin-top:10px}</style></head><body>";
    
    html += "<h1>⚙️ Configuration</h1>";
    html += "<form method='POST' action='/save'>";
    
    html += "<h3>WiFi</h3>";
    html += "<input name='ssid' placeholder='WiFi SSID' value='" + String(config.ssid) + "'><br>";
    html += "<input name='pass' type='password' placeholder='WiFi Password' value='" + String(config.password) + "'><br>";
    
    html += "<h3>Pool</h3>";
    html += "<input name='pool' placeholder='Pool Host' value='" + String(config.poolHost) + "'><br>";
    html += "<input name='port' type='number' placeholder='Pool Port' value='" + String(config.poolPort) + "'><br>";
    
    html += "<h3>Mining</h3>";
    html += "<input name='addr' placeholder='Wallet Address' value='" + String(config.btcAddress) + "'><br>";
    html += "<input name='worker' placeholder='Worker Name' value='" + String(config.workerName) + "'><br>";
    
    html += "<h3>Slaves (comma-separated hex addresses)</h3>";
    String slaveStr = "";
    for(int i = 0; i < config.numSlaves; i++) {
        if(i > 0) slaveStr += ",";
        slaveStr += "0x" + String(config.slaveAddresses[i], HEX);
    }
    html += "<input name='slaves' placeholder='0x08,0x09,0x0A,0x0B' value='" + slaveStr + "'><br>";
    
    html += "<br><button type='submit'>Save & Restart</button>";
    html += "</form>";
    
    html += "<p><a href='/' style='color:#0ff'>← Back to Status</a></p>";
    html += "</body></html>";
    return html;
}

void handleRoot() {
    webServer.send(200, "text/html", getStatusPage());
}

void handleConfig() {
    webServer.send(200, "text/html", getConfigPage());
}

void handleSave() {
    if(webServer.hasArg("ssid")) strncpy(config.ssid, webServer.arg("ssid").c_str(), 31);
    if(webServer.hasArg("pass")) strncpy(config.password, webServer.arg("pass").c_str(), 63);
    if(webServer.hasArg("pool")) strncpy(config.poolHost, webServer.arg("pool").c_str(), 63);
    if(webServer.hasArg("port")) config.poolPort = webServer.arg("port").toInt();
    if(webServer.hasArg("addr")) strncpy(config.btcAddress, webServer.arg("addr").c_str(), 63);
    if(webServer.hasArg("worker")) strncpy(config.workerName, webServer.arg("worker").c_str(), 31);
    
    if(webServer.hasArg("slaves")) {
        String slaveArg = webServer.arg("slaves");
        config.numSlaves = 0;
        int pos = 0;
        while(pos < slaveArg.length() && config.numSlaves < 16) {
            int comma = slaveArg.indexOf(',', pos);
            String addr = (comma >= 0) ? slaveArg.substring(pos, comma) : slaveArg.substring(pos);
            addr.trim();
            config.slaveAddresses[config.numSlaves++] = strtoul(addr.c_str(), NULL, 16);
            pos = (comma >= 0) ? comma + 1 : slaveArg.length();
        }
    }
    
    config.magic = 0xDEADBEEF;
    EEPROM.put(0, config);
    EEPROM.commit();
    
    webServer.send(200, "text/html", "<html><body><h1>Saved! Restarting...</h1></body></html>");
    delay(1000);
    ESP.restart();
}

void handleApi() {
    StaticJsonDocument<1024> doc;
    doc["hashrate"] = totalHashrate;
    doc["shares_found"] = sharesFound;
    doc["shares_accepted"] = sharesAccepted;
    doc["shares_rejected"] = sharesRejected;
    doc["connected"] = stratumClient.connected();
    doc["job_valid"] = currentJob.valid;
    
    JsonArray slavesArr = doc.createNestedArray("slaves");
    for(int i = 0; i < config.numSlaves; i++) {
        JsonObject s = slavesArr.createNestedObject();
        s["address"] = slaves[i].address;
        s["online"] = slaves[i].online;
        s["hashrate"] = slaves[i].smoothedHashrate;
        s["hashrate_raw"] = slaves[i].hashrate;
    }
    
    String json;
    serializeJson(doc, json);
    webServer.send(200, "application/json", json);
}

void setupWebServer() {
    webServer.on("/", handleRoot);
    webServer.on("/config", handleConfig);
    webServer.on("/save", HTTP_POST, handleSave);
    webServer.on("/api/status", handleApi);
    webServer.begin();
    Serial.println("Web server started on port 80");
}

// ============== DISPLAY ==============

#if USE_OLED
// ============== ANIMATION STATE ==============
#define MAX_PARTICLES 32
#define EXPLOSION_PARTICLES 24  // Particles in explosion
#define ANIM_DURATION 20000  // 20 seconds animation
#define STATS_DURATION 3000  // 3 seconds stats
#define SHARES_PER_EXPLOSION 5  // Explode every N shares

struct Particle {
    float x, y;
    float vx, vy;
    uint8_t life;
    bool active;
    bool isExplosion;  // true = explosion particle (flies outward)
};

Particle particles[MAX_PARTICLES];
unsigned long displayModeTimer = 0;
bool showingAnimation = true;
uint8_t frameCount = 0;
float pulsePhase = 0;
bool shareFlash = false;
unsigned long shareFlashTime = 0;

// Charge-up and explosion state
uint8_t shareChargeLevel = 0;  // 0 to SHARES_PER_EXPLOSION-1
bool explosionActive = false;
unsigned long explosionStartTime = 0;

// Initialize particles
void initParticles() {
    for(int i = 0; i < MAX_PARTICLES; i++) {
        particles[i].active = false;
        particles[i].isExplosion = false;
    }
}

// Spawn a particle from a slave "node" (flows toward core)
void spawnParticle(int slaveIdx) {
    for(int i = 0; i < MAX_PARTICLES; i++) {
        if(!particles[i].active) {
            // Slaves positioned on left side, stacked vertically (in blue zone)
            particles[i].x = 8;
            particles[i].y = 22 + slaveIdx * 11;  // Match node positions
            // Velocity toward center-right, with some randomness
            particles[i].vx = 1.5 + (random(100) / 100.0);
            particles[i].vy = (random(100) - 50) / 50.0;
            particles[i].life = 40 + random(20);
            particles[i].active = true;
            particles[i].isExplosion = false;
            break;
        }
    }
}

// Spawn explosion particles from the core (burst outward!)
void spawnExplosion() {
    int coreX = 100;
    int coreY = 40;
    
    // Clear existing particles and spawn explosion
    for(int i = 0; i < MAX_PARTICLES; i++) {
        particles[i].active = false;
    }
    
    // Spawn particles in all directions
    for(int i = 0; i < EXPLOSION_PARTICLES && i < MAX_PARTICLES; i++) {
        // Random angle for each particle
        float angle = (i * 360.0 / EXPLOSION_PARTICLES) + random(20) - 10;
        float radians = angle * 3.14159 / 180.0;
        float speed = 2.0 + (random(100) / 50.0);  // 2.0 to 4.0
        
        particles[i].x = coreX;
        particles[i].y = coreY;
        particles[i].vx = cos(radians) * speed;
        particles[i].vy = sin(radians) * speed;
        particles[i].life = 30 + random(20);  // Shorter life for snappy explosion
        particles[i].active = true;
        particles[i].isExplosion = true;
    }
    
    explosionActive = true;
    explosionStartTime = millis();
}

// Update particle positions
void updateParticles() {
    for(int i = 0; i < MAX_PARTICLES; i++) {
        if(particles[i].active) {
            particles[i].x += particles[i].vx;
            particles[i].y += particles[i].vy;
            particles[i].life--;
            
            // Explosion particles slow down slightly (drag effect)
            if(particles[i].isExplosion) {
                particles[i].vx *= 0.96;
                particles[i].vy *= 0.96;
            }
            
            // Fade out or go off screen
            if(particles[i].life == 0 || particles[i].x > 128 || particles[i].x < 0 ||
               particles[i].y < 17 || particles[i].y > 64) {
                particles[i].active = false;
            }
        }
    }
    
    // Check if explosion is done
    if(explosionActive && millis() - explosionStartTime > 800) {
        explosionActive = false;
    }
}

// Draw the mining animation
void drawAnimation() {
    u8g2.clearBuffer();
    frameCount++;
    
    // Pulse speed increases with charge level!
    float pulseSpeed = 0.15 + (shareChargeLevel * 0.08);  // Gets faster as we charge
    pulsePhase += pulseSpeed;
    
    // === YELLOW BAND (top 16 pixels) ===
    // Hashrate display in yellow zone
    u8g2.setFont(u8g2_font_7x14B_tf);  // Bold font for visibility
    char hrStr[20];
    sprintf(hrStr, "%.1f kH/s", totalHashrate / 1000.0);
    u8g2.drawStr(0, 12, hrStr);
    
    // Show charge level as dots in top right
    for(int i = 0; i < shareChargeLevel; i++) {
        u8g2.drawDisc(90 + i * 8, 7, 2);
    }
    
    // Draw pickaxe animation in yellow zone (top right)
    int pickX = 118;
    int pickY = 6;
    int swing = (int)(sin(pulsePhase * 2) * 3);
    u8g2.drawLine(pickX, pickY + 6, pickX + swing, pickY);
    u8g2.drawLine(pickX + swing - 3, pickY - 1, pickX + swing + 3, pickY + 1);
    
    // === BLUE ZONE (below y=16) ===
    
    // Calculate spawn rate based on hashrate (more hash = more particles)
    int spawnRate = 1;
    if(totalHashrate > 50000) spawnRate = 2;
    if(totalHashrate > 100000) spawnRate = 3;
    if(totalHashrate > 200000) spawnRate = 4;
    
    // Spawn particles from active slaves (only if not exploding)
    if(!explosionActive && frameCount % (6 - spawnRate) == 0) {
        for(int i = 0; i < config.numSlaves; i++) {
            if(slaves[i].online && slaves[i].hashrate > 0) {
                spawnParticle(i);
            }
        }
    }
    
    updateParticles();
    
    // Draw "The Core" - pulsing center target (shifted down into blue zone)
    int coreX = 100;
    int coreY = 40;  // Moved down from 32
    
    // Core SIZE grows with charge level!
    float baseSize = 6 + shareChargeLevel * 2;  // 6 to 14 pixels
    float pulseAmount = 0.3 + shareChargeLevel * 0.15;  // Pulse intensity increases
    float pulse = sin(pulsePhase) * pulseAmount + 1.0;
    int coreSize = (int)(baseSize * pulse);
    
    // During explosion - draw expanding rings instead of core
    if(explosionActive) {
        unsigned long elapsed = millis() - explosionStartTime;
        int ring1 = elapsed / 15;  // Fast expanding ring
        int ring2 = elapsed / 25;  // Slower ring
        if(ring1 < 40) u8g2.drawCircle(coreX, coreY, ring1);
        if(ring2 < 30) u8g2.drawCircle(coreX, coreY, ring2);
        // Small residual core
        u8g2.drawDisc(coreX, coreY, 3);
    } else {
        // Normal core drawing with charge glow
        // Outer glow rings (more rings = more charge)
        for(int ring = 0; ring < shareChargeLevel; ring++) {
            u8g2.drawCircle(coreX, coreY, coreSize + 4 + ring * 3);
        }
        
        // Core circles
        u8g2.drawDisc(coreX, coreY, coreSize/2);
        u8g2.drawCircle(coreX, coreY, coreSize);
        u8g2.drawCircle(coreX, coreY, coreSize + 2);
    }
    
    // Draw slave nodes on left (starting at y=22, safely in blue zone)
    for(int i = 0; i < config.numSlaves; i++) {
        int nodeY = 22 + i * 11;  // Start at 22, spaced 11px apart
        if(slaves[i].online) {
            // Active node - filled with activity indicator
            u8g2.drawDisc(8, nodeY, 4);
            // Small activity sparkle
            if(slaves[i].hashrate > 0 && (frameCount + i * 7) % 8 < 4) {
                u8g2.drawPixel(8 + random(3) - 1, nodeY + random(3) - 1);
            }
        } else {
            // Inactive node - hollow
            u8g2.drawCircle(8, nodeY, 4);
        }
    }
    
    // Draw particles as small dots/lines showing "hashes" flowing
    for(int i = 0; i < MAX_PARTICLES; i++) {
        if(particles[i].active) {
            int px = (int)particles[i].x;
            int py = (int)particles[i].y;
            
            if(particles[i].isExplosion) {
                // Explosion particles - bigger, with trails!
                if(particles[i].life > 35) {
                    // Fresh explosion - draw as small burst
                    u8g2.drawDisc(px, py, 2);
                } else if(particles[i].life > 20) {
                    // Mid-flight - line with direction
                    int tx = px - (int)(particles[i].vx * 2);
                    int ty = py - (int)(particles[i].vy * 2);
                    u8g2.drawLine(px, py, tx, ty);
                    u8g2.drawPixel(px, py);
                } else if(particles[i].life > 10) {
                    // Fading - just dots
                    u8g2.drawPixel(px, py);
                    u8g2.drawPixel(px-1, py);
                } else {
                    // Almost gone
                    u8g2.drawPixel(px, py);
                }
            } else {
                // Normal hash particles flowing toward core
                if(particles[i].life > 30) {
                    u8g2.drawLine(px, py, px + 2, py);
                } else if(particles[i].life > 15) {
                    u8g2.drawPixel(px, py);
                    u8g2.drawPixel(px + 1, py);
                } else {
                    u8g2.drawPixel(px, py);
                }
            }
        }
    }
    
    // Draw connection lines from nodes toward core (faint)
    for(int i = 0; i < config.numSlaves; i++) {
        if(slaves[i].online) {
            int nodeY = 22 + i * 11;
            // Dashed line effect
            for(int x = 15; x < 90; x += 8) {
                if((x + frameCount * 2) % 16 < 8) {
                    u8g2.drawPixel(x, nodeY + (coreY - nodeY) * (x - 15) / 75);
                }
            }
        }
    }
    
    u8g2.sendBuffer();
}

// Trigger share found - charge up and explode every 5 shares!
void triggerShareFlash() {
    shareChargeLevel++;
    
    if(shareChargeLevel >= SHARES_PER_EXPLOSION) {
        // BOOM! Trigger explosion
        spawnExplosion();
        shareChargeLevel = 0;  // Reset charge
        Serial.println(">>> DISPLAY: EXPLOSION! (5 shares reached)");
    } else {
        Serial.printf(">>> DISPLAY: Charge level %d/%d\n", shareChargeLevel, SHARES_PER_EXPLOSION);
    }
    
    shareFlash = true;
    shareFlashTime = millis();
}

void updateDisplay() {
    unsigned long now = millis();
    
    // Toggle between animation and stats
    if(showingAnimation) {
        if(now - displayModeTimer > ANIM_DURATION) {
            showingAnimation = false;
            displayModeTimer = now;
        }
        drawAnimation();
    } else {
        if(now - displayModeTimer > STATS_DURATION) {
            showingAnimation = true;
            displayModeTimer = now;
        }
        drawStats();
    }
}

void drawStats() {
    u8g2.clearBuffer();
    
    // Use bigger font - 7x14 pixels, fits 4 lines on 64px height
    u8g2.setFont(u8g2_font_7x14_tf);
    
    // Line 1: Connection status (y=14)
    u8g2.setCursor(0, 14);
    u8g2.print(stratumClient.connected() ? "Pool: OK" : "OFFLINE!");
    
    // Line 2: Hashrate (y=30)
    u8g2.setCursor(0, 30);
    u8g2.printf("%.1f kH/s", totalHashrate / 1000.0);
    
    // Line 3: Shares (y=46)
    u8g2.setCursor(0, 46);
    u8g2.printf("A:%u R:%u", sharesAccepted, sharesRejected);
    
    // Line 4: Slaves online (y=62)
    u8g2.setCursor(0, 62);
    int online = 0;
    for(int i = 0; i < config.numSlaves; i++) if(slaves[i].online) online++;
    u8g2.printf("Slaves:%d/%d", online, config.numSlaves);
    
    u8g2.sendBuffer();
}
#endif

// ============== SETUP & LOOP ==============

void setup() {
    Serial.begin(115200);
    delay(1000);
    
    Serial.println("\n================================");
    Serial.println("SHA256 Mining Cluster Master v1.0");
    Serial.println("================================\n");
    
    // Load config from EEPROM
    EEPROM.begin(512);
    Config savedConfig;
    EEPROM.get(0, savedConfig);
    if(savedConfig.magic == 0xDEADBEEF) {
        config = savedConfig;
        Serial.println("Loaded saved config");
    }
    
    // Initialize I2C master - slower speed for reliability with multiple slaves
    Wire.begin(4, 5);  // SDA=GPIO4, SCL=GPIO5
    Wire.setClock(100000);  // 100kHz instead of 400kHz - more reliable with 4+ devices
    
    // Initialize attention line - signals slaves to pause for I2C reads
    pinMode(ATTENTION_PIN, OUTPUT);
    digitalWrite(ATTENTION_PIN, LOW);  // Start low (slaves hashing)
    
    // Initialize slaves array
    for(int i = 0; i < config.numSlaves; i++) {
        slaves[i].address = config.slaveAddresses[i];
        slaves[i].online = false;
        slaves[i].hashrate = 0;
        slaves[i].smoothedHashrate = 0;
        slaves[i].lastSubmittedNonce = 0;
        slaves[i].lastSubmittedJobId = 0;
    }
    
    #if USE_OLED
    u8g2.begin();
    initParticles();  // Initialize animation system
    u8g2.clearBuffer();
    u8g2.setFont(u8g2_font_7x14_tf);
    u8g2.drawStr(0, 30, "Connecting...");
    u8g2.sendBuffer();
    #endif
    
    // Initialize share target with default difficulty
    difficultyToTarget(poolDifficulty, shareTarget);
    
    // Connect WiFi
    WiFi.begin(config.ssid, config.password);
    Serial.print("Connecting to WiFi");
    while(WiFi.status() != WL_CONNECTED) {
        delay(500);
        Serial.print(".");
    }
    Serial.println("\nWiFi connected: " + WiFi.localIP().toString());
    
    // Setup web server
    setupWebServer();
    
    // Connect to pool
    connectToPool();
    
    currentJob.valid = false;
}

void loop() {
    // Handle web server
    webServer.handleClient();
    
    // Handle stratum connection
    if(!stratumClient.connected()) {
        Serial.println("Pool disconnected, reconnecting...");
        connectToPool();
        delay(5000);
        return;
    }
    
    // Process stratum messages
    processStratum();
    
    // Poll slaves every 500ms
    static unsigned long lastPoll = 0;
    if(millis() - lastPoll > 500) {
        lastPoll = millis();
        pollSlaves();
    }
    
    // Update display every 50ms for smooth animation
    #if USE_OLED
    static unsigned long lastDisplay = 0;
    if(millis() - lastDisplay > 50) {
        lastDisplay = millis();
        updateDisplay();
    }
    #endif
    
    // Print status summary every 30 seconds
    static unsigned long lastStatus = 0;
    if(millis() - lastStatus > 30000) {
        lastStatus = millis();
        Serial.println("\n========== STATUS SUMMARY ==========");
        Serial.printf("Pool connected: %s\n", stratumClient.connected() ? "YES" : "NO");
        Serial.printf("Job valid: %s\n", currentJob.valid ? "YES" : "NO");
        Serial.printf("Pool difficulty: %.8f\n", poolDifficulty);
        Serial.printf("ExtraNonce1: %s (size %d)\n", extraNonce1.c_str(), extraNonce2Size);
        Serial.printf("Total hashrate: %u H/s (%.2f kH/s)\n", totalHashrate, totalHashrate/1000.0);
        Serial.printf("Shares found: %u, Accepted: %u, Rejected: %u\n", sharesFound, sharesAccepted, sharesRejected);
        Serial.printf("Current job ID: %s\n", currentJob.jobId.c_str());
        for(int i = 0; i < config.numSlaves; i++) {
            Serial.printf("  Slave 0x%02X: %s, %u H/s\n", 
                slaves[i].address, 
                slaves[i].online ? "ONLINE" : "OFFLINE",
                slaves[i].smoothedHashrate);
        }
        Serial.println("====================================\n");
    }
    
    delay(10);
}
