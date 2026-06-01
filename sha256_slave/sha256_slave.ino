/*
 * SHA256 Mining Slave for ESP32
 * Part of the ESP32 Lottery Mining Cluster
 * 
 * Features:
 * - Hardware-accelerated double SHA256 (Bitcoin PoW)
 * - Dual-core parallel mining
 * - I2C slave communication
 * - Nonce range partitioning
 * - Automatic hashrate reporting
 * 
 * Change I2C_ADDRESS for each slave: 0x08, 0x09, 0x0A, 0x0B, etc.
 */

#include <Arduino.h>
#include <Wire.h>
#include "mbedtls/sha256.h"

// ============== CONFIGURATION ==============
#define I2C_ADDRESS     0x0B    // CHANGE THIS: 0x08, 0x09, 0x0A, 0x0B...
#define I2C_SDA         21      // Default ESP32 I2C pins
#define I2C_SCL         22
#define I2C_FREQ        400000  // 400kHz Fast Mode

// Attention line - master signals when it wants to read I2C
#define ATTENTION_PIN   4       // D4 on ESP32 - connected to master's D8

// ============== PROTOCOL CONSTANTS ==============
// Commands from master
#define CMD_NEW_JOB     0x01    // New mining job
#define CMD_STOP        0x02    // Stop current job
#define CMD_STATUS      0x03    // Request status
#define CMD_SET_RANGE   0x04    // Set nonce range

// Responses to master
#define RESP_READY      0x00    // Ready for job
#define RESP_BUSY       0x01    // Currently mining
#define RESP_FOUND      0x02    // Found valid share!
#define RESP_EXHAUSTED  0x03    // Nonce range exhausted
#define RESP_ERROR      0xFF    // Error state

// ============== MINING STRUCTURES ==============
struct BlockHeader {
    uint32_t version;           // 4 bytes
    uint8_t  prevHash[32];      // 32 bytes
    uint8_t  merkleRoot[32];    // 32 bytes
    uint32_t timestamp;         // 4 bytes
    uint32_t bits;              // 4 bytes (difficulty target encoded)
    uint32_t nonce;             // 4 bytes (we iterate this)
} __attribute__((packed));      // Total: 80 bytes

struct MiningJob {
    BlockHeader header;
    uint8_t  target[32];        // 256-bit target for comparison
    uint32_t nonceStart;        // Our assigned range start
    uint32_t nonceEnd;          // Our assigned range end
    uint32_t jobId;             // Job identifier
    bool     valid;             // Is job valid?
};

struct MiningResult {
    uint8_t  status;            // RESP_* constant
    uint32_t nonce;             // Winning nonce (if found)
    uint32_t hashrate;          // Current hashrate
    uint32_t jobId;             // Which job this is for
    uint8_t  hash[32];          // The winning hash (for verification)
};

// ============== GLOBALS ==============
volatile MiningJob currentJob;
volatile MiningResult lastResult;
volatile bool hasNewJob = false;
volatile bool stopMining = false;
volatile bool shareFound = false;

// Statistics
volatile uint32_t totalHashes = 0;
volatile uint32_t hashrate = 0;
unsigned long lastHashrateCalc = 0;

// Attention line state - when HIGH, pause hashing for clean I2C reads
volatile bool attentionActive = false;

// Track if we've already sent the current share to master
volatile bool shareSentToMaster = false;

// Track current nonce position for each core (to resume after finding share)
volatile uint32_t currentNonceCore0 = 0;
volatile uint32_t currentNonceCore1 = 0;
volatile bool noncePositionValid = false;  // Reset when new job arrives

// I2C buffer
uint8_t i2cRxBuffer[140];  // Increased for larger job packet (133+ bytes)
uint8_t i2cTxBuffer[64];
volatile int i2cRxLen = 0;
volatile bool i2cDataReady = false;

// FreeRTOS handles
TaskHandle_t miningTask0;
TaskHandle_t miningTask1;
SemaphoreHandle_t jobMutex;

// ============== HELPER FUNCTIONS ==============

void printHex(const char* label, const uint8_t* data, int len) {
    Serial.printf("%s: ", label);
    for(int i = 0; i < len; i++) {
        Serial.printf("%02x", data[i]);
    }
    Serial.println();
}

void reverseBytes(uint8_t* data, int len) {
    for(int i = 0; i < len/2; i++) {
        uint8_t temp = data[i];
        data[i] = data[len-1-i];
        data[len-1-i] = temp;
    }
}

// Compare two 256-bit numbers: -1 if a < b, 0 if equal, 1 if a > b
// CRITICAL FIX: Pool uses LITTLE-ENDIAN interpretation (byte[31] is MSB)
// We compare from byte[31] down to byte[0] to match pool behavior
// Valid hashes need small values at byte[31], byte[30], etc.
int compare256(const uint8_t* a, const uint8_t* b) {
    for(int i = 31; i >= 0; i--) {
        if(a[i] < b[i]) return -1;
        if(a[i] > b[i]) return 1;
    }
    return 0;
}

// NerdMiner-style difficulty calculation from hash
// Treats hash as 256-bit LITTLE-ENDIAN number and computes difficulty
static const double truediffone = 26959535291011309493156476344723991336010898738574164086137773096960.0;

double le256todouble(const uint8_t* target) {
    const uint64_t* data64;
    double dcut64;

    data64 = (const uint64_t*)(target + 24);
    dcut64 = *data64 * 6277101735386680763835789423207666416102355444464034512896.0;

    data64 = (const uint64_t*)(target + 16);
    dcut64 += *data64 * 340282366920938463463374607431768211456.0;

    data64 = (const uint64_t*)(target + 8);
    dcut64 += *data64 * 18446744073709551616.0;

    data64 = (const uint64_t*)(target);
    dcut64 += *data64;

    return dcut64;
}

double diff_from_target(const uint8_t* hash) {
    // CRITICAL: SHA256 outputs big-endian (zeros at byte[0] for "good" hashes)
    // le256todouble expects little-endian (zeros at byte[24-31] for high values)
    // We MUST reverse to get correct difficulty calculation!
    // 
    // Example: hash 0000001234... (big-endian, small number, HIGH difficulty)
    //   Without reverse: le256 sees 00 00 00 as LSB, random bytes as MSB = HUGE number = LOW diff
    //   With reverse: le256 sees 00 00 00 as MSB = SMALL number = HIGH diff
    uint8_t reversed[32];
    for(int i = 0; i < 32; i++) {
        reversed[i] = hash[31 - i];
    }
    double dcut64 = le256todouble(reversed);
    if(dcut64 == 0) dcut64 = 1;
    return truediffone / dcut64;
}

// ============== SHA256 MINING CORE ==============

// Check if hash meets target (hash < target = valid share)
bool hashMeetsTarget(const uint8_t* hash, const uint8_t* target) {
    return compare256(hash, target) < 0;
}

// Double SHA256 hash (Bitcoin's proof-of-work)
// SHA256 output is big-endian - byte[0] is most significant
// A valid Bitcoin hash has small values in first bytes (leading zeros when displayed)
void doubleSHA256(const uint8_t* data, size_t len, uint8_t* hash) {
    uint8_t firstHash[32];
    
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, data, len);
    mbedtls_sha256_finish(&ctx, firstHash);
    mbedtls_sha256_free(&ctx);
    
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, firstHash, 32);
    mbedtls_sha256_finish(&ctx, hash);
    mbedtls_sha256_free(&ctx);
    
    // NO reversal needed - SHA256 big-endian output matches target format
}

// Mining function for a single core
// Global flag for debug printing
bool printedTarget = false;
double poolDifficulty = 0.0;

void mineBlock(int coreId, int step, int offset) {
    if(!currentJob.valid) return;
    
    BlockHeader header;
    uint8_t hash[32];
    
    memcpy(&header, (void*)&currentJob.header, sizeof(BlockHeader));
    
    // Resume from saved position if valid, otherwise start fresh
    uint32_t start;
    if(noncePositionValid) {
        // Resume from where we left off (skip past the nonce we just found)
        start = (coreId == 0) ? currentNonceCore0 : currentNonceCore1;
        start += step;  // Move past the last processed nonce
    } else {
        // Fresh start for new job
        start = currentJob.nonceStart + offset;
    }
    
    uint32_t end = currentJob.nonceEnd;
    uint32_t yieldCounter = 0;
    uint32_t debugCounter = 0;
    
    // Print pool difficulty once at start of new job
    if(!printedTarget) {
        printedTarget = true;
        Serial.printf("Mining with pool difficulty: %.8f\n", poolDifficulty);
    }
    
    for(uint32_t nonce = start; nonce <= end && !stopMining && !shareFound; nonce += step) {
        // Check attention line - if master wants to read, pause briefly
        if(digitalRead(ATTENTION_PIN) == HIGH) {
            // Master is about to poll - let it complete
            while(digitalRead(ATTENTION_PIN) == HIGH) {
                delayMicroseconds(100);
            }
        }
        
        header.nonce = nonce;
        
        doubleSHA256((uint8_t*)&header, 80, hash);
        totalHashes++;
        
        // Feed watchdog every 10000 hashes to prevent crash
        if(++yieldCounter >= 10000) {
            yieldCounter = 0;
            // Save position so we can resume if interrupted by other core finding share
            if(coreId == 0) currentNonceCore0 = nonce;
            else currentNonceCore1 = nonce;
            noncePositionValid = true;
            vTaskDelay(1);  // Let IDLE task run
        }
        
        // Debug: print hash every 100k hashes (more frequent for debugging)
        if(++debugCounter >= 100000) {
            debugCounter = 0;
            double hashDiff = diff_from_target(hash);
            Serial.printf("Sample @ 0x%08X: diff=%.6f (need>%.6f) hash=%02x%02x%02x%02x...\n", 
                nonce, hashDiff, poolDifficulty, hash[0], hash[1], hash[2], hash[3]);
        }
        
        // Direct target comparison (most reliable method)
        // Valid share: hash < target (big-endian comparison)
        if(hashMeetsTarget(hash, (const uint8_t*)currentJob.target)) {
            // FOUND!
            double hashDifficulty = diff_from_target(hash);  // For logging only
            shareFound = true;
            stopMining = true;
            
            // Save position for this core (other core saves periodically)
            if(coreId == 0) currentNonceCore0 = nonce;
            else currentNonceCore1 = nonce;
            noncePositionValid = true;  // In case this is before first periodic save
            
            xSemaphoreTake(jobMutex, portMAX_DELAY);
            lastResult.status = RESP_FOUND;
            lastResult.nonce = nonce;
            lastResult.jobId = currentJob.jobId;
            memcpy((void*)lastResult.hash, hash, 32);
            shareSentToMaster = false;  // New share ready to send
            xSemaphoreGive(jobMutex);
            
            Serial.printf("\n*** SHARE FOUND! Nonce: 0x%08X ***\n", nonce);
            Serial.printf("Hash difficulty: %.8f (pool: %.8f)\n", hashDifficulty, poolDifficulty);
            printHex("Hash", hash, 32);
            printHex("Target", (const uint8_t*)currentJob.target, 32);
            
            // Print full 80-byte header for debugging
            Serial.print("Header (80 bytes): ");
            for(int i = 0; i < 80; i++) {
                if(((uint8_t*)&header)[i] < 16) Serial.print("0");
                Serial.print(((uint8_t*)&header)[i], HEX);
            }
            Serial.println();
            
            Serial.printf("Hash < Target: %s\n", hashMeetsTarget(hash, (const uint8_t*)currentJob.target) ? "YES (valid)" : "NO (invalid)");
            return;
        }
    }
    
    if(!shareFound && !stopMining) {
        xSemaphoreTake(jobMutex, portMAX_DELAY);
        lastResult.status = RESP_EXHAUSTED;
        lastResult.jobId = currentJob.jobId;
        xSemaphoreGive(jobMutex);
    }
}

// ============== FREERTOS TASKS ==============

void miningTaskCore0(void* parameter) {
    while(true) {
        if(hasNewJob && currentJob.valid && !shareFound) {
            hasNewJob = false;
            mineBlock(0, 2, 0);  // coreId=0
        }
        vTaskDelay(1);
    }
}

void miningTaskCore1(void* parameter) {
    while(true) {
        if(currentJob.valid && !shareFound && !stopMining) {
            mineBlock(1, 2, 1);  // coreId=1
        }
        vTaskDelay(1);
    }
}

void statsTask(void* parameter) {
    while(true) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        
        unsigned long now = millis();
        unsigned long elapsed = now - lastHashrateCalc;
        
        if(elapsed >= 1000) {
            hashrate = (totalHashes * 1000) / elapsed;
            totalHashes = 0;
            lastHashrateCalc = now;
            
            xSemaphoreTake(jobMutex, portMAX_DELAY);
            lastResult.hashrate = hashrate;
            xSemaphoreGive(jobMutex);
        }
    }
}

// ============== I2C HANDLERS ==============

void i2cReceiveEvent(int numBytes) {
    i2cRxLen = 0;
    while(Wire.available() && i2cRxLen < sizeof(i2cRxBuffer)) {
        i2cRxBuffer[i2cRxLen++] = Wire.read();
    }
    i2cDataReady = true;
}

void i2cRequestEvent() {
    xSemaphoreTake(jobMutex, portMAX_DELAY);
    
    // Only report RESP_FOUND if we haven't already sent this share
    if(lastResult.status == RESP_FOUND && !shareSentToMaster) {
        i2cTxBuffer[0] = RESP_FOUND;
        memcpy(&i2cTxBuffer[1], (void*)&lastResult.nonce, 4);
        memcpy(&i2cTxBuffer[5], (void*)&lastResult.hashrate, 4);
        memcpy(&i2cTxBuffer[9], (void*)&lastResult.jobId, 4);
        memcpy(&i2cTxBuffer[13], (void*)lastResult.hash, 32);
        Wire.write(i2cTxBuffer, 45);
        
        // Mark share as sent so we don't report it again
        shareSentToMaster = true;
        lastResult.status = RESP_BUSY;
        shareFound = false;
        stopMining = false;  // Resume mining for more shares
        hasNewJob = true;    // Signal mining tasks to continue
    } 
    else if(lastResult.status == RESP_BUSY || currentJob.valid) {
        i2cTxBuffer[0] = RESP_BUSY;
        memcpy(&i2cTxBuffer[1], (void*)&lastResult.hashrate, 4);
        Wire.write(i2cTxBuffer, 5);
    }
    else if(lastResult.status == RESP_EXHAUSTED) {
        memcpy(&i2cTxBuffer[1], (void*)&lastResult.jobId, 4);
        Wire.write(i2cTxBuffer, 5);
        lastResult.status = RESP_READY;
    }
    else {
        i2cTxBuffer[0] = RESP_READY;
        memcpy(&i2cTxBuffer[1], (void*)&hashrate, 4);
        Wire.write(i2cTxBuffer, 5);
    }
    
    xSemaphoreGive(jobMutex);
}

void processI2CData() {
    if(!i2cDataReady || i2cRxLen == 0) return;
    i2cDataReady = false;
    
    uint8_t cmd = i2cRxBuffer[0];
    
    // DEBUG: Always print what we received
    Serial.printf("I2C RX: %d bytes, cmd=0x%02X\n", i2cRxLen, cmd);
    
    switch(cmd) {
        case CMD_NEW_JOB: {
            // Accept 125 bytes (without difficulty) or 133 bytes (with difficulty)
            if(i2cRxLen >= 125) {
                stopMining = true;
                shareFound = false;
                shareSentToMaster = true;  // Clear any pending share from old job
                noncePositionValid = false;  // Start fresh with new job's nonce range
                vTaskDelay(10);
                
                xSemaphoreTake(jobMutex, portMAX_DELAY);
                
                memcpy((void*)&currentJob.header, &i2cRxBuffer[1], 80);
                memcpy((void*)currentJob.target, &i2cRxBuffer[81], 32);
                
                // CRITICAL FIX: Reverse target bytes from BE to LE format
                // Master sends BE format, but pool uses LE comparison
                uint8_t tempTarget[32];
                for(int i = 0; i < 32; i++) {
                    tempTarget[i] = currentJob.target[31 - i];
                }
                memcpy((void*)currentJob.target, tempTarget, 32);
                
                memcpy((void*)&currentJob.nonceStart, &i2cRxBuffer[113], 4);
                memcpy((void*)&currentJob.nonceEnd, &i2cRxBuffer[117], 4);
                memcpy((void*)&currentJob.jobId, &i2cRxBuffer[121], 4);
                // Compute pool difficulty from received target for logging
                // The target is the actual comparison value - use it directly
                poolDifficulty = diff_from_target((const uint8_t*)currentJob.target);
                currentJob.valid = true;
                
                lastResult.status = RESP_BUSY;
                lastResult.jobId = currentJob.jobId;
                
                xSemaphoreGive(jobMutex);
                
                stopMining = false;
                hasNewJob = true;
                
                // Reset debug flag so we print target for this job
                printedTarget = false;
                
                Serial.printf("\n=== New Job %u ===\n", currentJob.jobId);
                Serial.printf("Pool difficulty: %.8f\n", poolDifficulty);
                printHex("Share Target", (const uint8_t*)currentJob.target, 32);
                Serial.printf("Nonce range: 0x%08X - 0x%08X\n", 
                    currentJob.nonceStart, currentJob.nonceEnd);
                
                // Quick sanity check of diff calculation
                // Expected: all-zeros = HUGE (max diff), all-ff = TINY (~0), 3-zeros = ~0.003-0.004
                uint8_t testHash1[32] = {0};  // All zeros = max difficulty
                uint8_t testHash2[32] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                                         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                                         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                                         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff};
                uint8_t testHash3[32] = {0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,  // 3 leading zero bytes
                                         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                                         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                                         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff};
                Serial.printf("Diff test: all-zeros=%.2f (expect HUGE), all-ff=%.10f (expect ~0), 3-zeros=%.6f (expect ~0.003)\n",
                    diff_from_target(testHash1), diff_from_target(testHash2), diff_from_target(testHash3));
                Serial.printf("For pool diff %.6f, we need hash diff > %.6f to find share\n", poolDifficulty, poolDifficulty);
            } else {
                Serial.printf("!!! JOB REJECTED: Only %d bytes (need 125+)\n", i2cRxLen);
            }
            break;
        }
        
        case CMD_STOP: {
            stopMining = true;
            currentJob.valid = false;
            lastResult.status = RESP_READY;
            Serial.println("Mining stopped");
            break;
        }
        
        case CMD_SET_RANGE: {
            if(i2cRxLen >= 9) {
                xSemaphoreTake(jobMutex, portMAX_DELAY);
                memcpy((void*)&currentJob.nonceStart, &i2cRxBuffer[1], 4);
                memcpy((void*)&currentJob.nonceEnd, &i2cRxBuffer[5], 4);
                xSemaphoreGive(jobMutex);
            }
            break;
        }
    }
}

// ============== SETUP & LOOP ==============

void setup() {
    Serial.begin(115200);
    delay(1000);
    
    Serial.println("\n================================");
    Serial.println("SHA256 Mining Slave v1.0");
    Serial.printf("I2C Address: 0x%02X\n", I2C_ADDRESS);
    Serial.println("================================\n");
    
    // Initialize attention line - master pulls HIGH when it wants to read
    pinMode(ATTENTION_PIN, INPUT_PULLDOWN);
    
    jobMutex = xSemaphoreCreateMutex();
    
    currentJob.valid = false;
    lastResult.status = RESP_READY;
    lastResult.hashrate = 0;
    shareSentToMaster = true;  // No share pending initially
    noncePositionValid = false;  // Will start fresh on first job
    
    Wire.begin(I2C_ADDRESS, I2C_SDA, I2C_SCL, I2C_FREQ);
    Wire.onReceive(i2cReceiveEvent);
    Wire.onRequest(i2cRequestEvent);
    
    xTaskCreatePinnedToCore(miningTaskCore0, "Mine0", 8192, NULL, 1, &miningTask0, 0);
    xTaskCreatePinnedToCore(miningTaskCore1, "Mine1", 8192, NULL, 1, &miningTask1, 1);
    xTaskCreate(statsTask, "Stats", 2048, NULL, 0, NULL);
    
    Serial.println("Ready for jobs!");
}

void loop() {
    processI2CData();
    
    static unsigned long lastStatus = 0;
    if(millis() - lastStatus > 5000) {
        lastStatus = millis();
        Serial.printf("Status: %s | Hashrate: %u H/s\n",
            currentJob.valid ? "Mining" : "Idle", hashrate);
    }
    
    delay(10);
}
