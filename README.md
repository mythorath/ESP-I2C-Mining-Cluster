# ESP32 SHA256 Mining Cluster

A hardwired I2C cluster for SHA256 lottery mining (Bitcoin, DigiByte, etc.)

## Architecture

```
                     ┌─────────────────────┐
                     │   ESP8266 Master    │
                     │ - WiFi → Pool       │
                     │ - Web Config (:80)  │
                     │ - OLED Display      │
                     └──────────┬──────────┘
                                │ I2C Bus (400kHz)
        ┌───────────┬───────────┼───────────┬───────────┐
        │           │           │           │           │
        ▼           ▼           ▼           ▼           ▼
    ┌───────┐   ┌───────┐   ┌───────┐   ┌───────┐   ┌───────┐
    │ 0x08  │   │ 0x09  │   │ 0x0A  │   │ 0x0B  │   │ ...   │
    │ ESP32 │   │ ESP32 │   │ ESP32 │   │ ESP32 │   │ ESP32 │
    │~100kH │   │~100kH │   │~100kH │   │~100kH │   │~100kH │
    └───────┘   └───────┘   └───────┘   └───────┘   └───────┘
```

## Quick Start

### 1. Flash Slaves (ESP32)

Edit `sha256_slave/sha256_slave.ino`:
- Change `I2C_ADDRESS` for each slave: `0x08`, `0x09`, `0x0A`, `0x0B`, etc.

Flash each ESP32 with Arduino IDE:
- Board: "ESP32 Dev Module"
- Partition: "Default 4MB with spiffs"
- Upload Speed: 921600

### 2. Flash Master (ESP8266)

Edit `sha256_master/sha256_master.ino` — replace the two placeholders near the top of the file:
- `YOUR_WIFI_SSID` → your network name
- `YOUR_WIFI_PASSWORD` → your network password

All other settings (pool host, wallet address, slave addresses) are configured via the web UI after boot — no further source edits needed.

Flash ESP8266 with Arduino IDE:
- Board: "NodeMCU 1.0 (ESP-12E Module)" or "Generic ESP8266 Module"
- Flash Size: 4MB (FS:1MB OTA:~1019KB)
- Upload Speed: 115200

### 3. Wiring

```
ESP8266 Master          ESP32 Slaves (all parallel)
──────────────          ─────────────────────────────
GPIO4 (D2) ─────────────── GPIO21 (SDA) on all slaves
GPIO5 (D1) ─────────────── GPIO22 (SCL) on all slaves
GND ───────────────────────GND (common ground)
                          
5V Power ─────────────────── VIN on all ESP32s
                             (use adequate power supply!)
```

**Important:** 
- Add 4.7kΩ pull-up resistors on SDA and SCL lines
- Use a 5V 3A+ power supply for 4+ ESP32s
- Add 100µF capacitor per ESP32 for stability

### 4. Configure via Web

1. Connect to same WiFi as master
2. Find master's IP (shown on OLED or serial)
3. Browse to `http://<IP>/config`
4. Set:
   - Pool: `dgb.solomining.io` port `3333` (DigiByte)
   - Wallet: Your DigiByte address
   - Slaves: `0x08,0x09,0x0A,0x0B`
5. Save & Restart

## Pools

| Coin | Pool | Port | Notes |
|------|------|------|-------|
| DigiByte | dgb.solomining.io | 3333 | **Recommended** - Best odds |
| Bitcoin | public-pool.io | 21496 | NerdMiner default |
| Bitcoin | solo.ckpool.org | 3333 | Classic solo pool |

## Protocol Details

### I2C Communication

**Master → Slave Commands:**
| Cmd | Name | Payload |
|-----|------|---------|
| 0x01 | NEW_JOB | header(80) + target(32) + nonceStart(4) + nonceEnd(4) + jobId(4) |
| 0x02 | STOP | (none) |
| 0x03 | STATUS | (none) |
| 0x04 | SET_RANGE | nonceStart(4) + nonceEnd(4) |

**Slave → Master Responses:**
| Status | Name | Payload |
|--------|------|---------|
| 0x00 | READY | hashrate(4) |
| 0x01 | BUSY | hashrate(4) |
| 0x02 | FOUND | nonce(4) + hashrate(4) + jobId(4) + hash(32) |
| 0x03 | EXHAUSTED | jobId(4) |

### Nonce Distribution

With 4 slaves, the 32-bit nonce space is divided:
- Slave 0x08: `0x00000000 - 0x3FFFFFFF`
- Slave 0x09: `0x40000000 - 0x7FFFFFFF`
- Slave 0x0A: `0x80000000 - 0xBFFFFFFF`
- Slave 0x0B: `0xC0000000 - 0xFFFFFFFF`

At 100 kH/s per slave, full nonce space takes ~3 hours to exhaust.
Pool typically sends new work every 30-60 seconds, so nonce exhaustion is rare.

## Expected Performance

| Slaves | Total Hashrate | Est. DGB Block Time |
|--------|----------------|---------------------|
| 4 | ~400 kH/s | ~12 years |
| 8 | ~800 kH/s | ~6 years |
| 16 | ~1.6 MH/s | ~3 years |
| 32 | ~3.2 MH/s | ~1.5 years |

## Scaling Beyond 16 Slaves

For >16 slaves, consider:

1. **I2C Bus Extenders**: TCA9548A multiplexer (8 channels per chip)
2. **Multiple Masters**: Each ESP8266 manages 8-10 slaves, all submit to same wallet
3. **Hierarchical**: Use ESP32 sub-masters with their own slave groups

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Status dashboard |
| `/config` | GET | Configuration page |
| `/save` | POST | Save configuration |
| `/api/status` | GET | JSON status for monitoring |

### Example API Response

```json
{
  "hashrate": 412000,
  "shares_found": 15,
  "shares_accepted": 14,
  "shares_rejected": 1,
  "connected": true,
  "job_valid": true,
  "slaves": [
    {"address": 8, "online": true, "hashrate": 103000},
    {"address": 9, "online": true, "hashrate": 102000},
    {"address": 10, "online": true, "hashrate": 105000},
    {"address": 11, "online": true, "hashrate": 102000}
  ]
}
```

## Troubleshooting

### "Pool disconnected, reconnecting..."
- Check WiFi signal strength
- Verify pool address and port
- Some pools rate-limit connections

### Slave shows 0 kH/s
- Check I2C wiring (SDA/SCL not swapped?)
- Verify I2C address matches slave code
- Add pull-up resistors (4.7kΩ)

### "Slave offline" 
- Check power supply (brownout during mining)
- Add 100µF capacitor near VIN
- Reduce I2C clock if long wires (`Wire.setClock(100000)`)

### No shares found
- Normal! At 400 kH/s on DigiByte, expect ~1 share per day at pool diff
- Monitor pool dashboard for your worker
- Check target calculation in serial output

## Files

```
sha256_slave/
  └── sha256_slave.ino    # ESP32 mining worker

sha256_master/
  └── sha256_master.ino   # ESP8266 cluster controller

tools/
  └── *.py                # Diagnostic scripts for debugging Stratum/share issues
```

## Dependencies

**ESP32 Slave:**
- Arduino ESP32 core (2.0+)
- Wire.h (built-in)
- mbedtls (built-in)

**ESP8266 Master:**
- Arduino ESP8266 core (3.0+)
- ArduinoJson (6.x)
- U8g2 (for OLED, optional)

## Credits

- Inspired by [NerdMiner v2](https://github.com/BitMaker-hub/NerdMiner_v2) by BitMaker — a solo-mining firmware for ESP32 that pioneered easy-to-build Bitcoin lottery mining on microcontrollers.
- Stratum v1 protocol reference: [Mining Pool Hub Stratum docs](https://slushpool.com/help/stratum-protocol/)

## License

MIT — see [LICENSE](LICENSE). Do whatever you want with it.
Good luck finding that block! ⛏️🎰
