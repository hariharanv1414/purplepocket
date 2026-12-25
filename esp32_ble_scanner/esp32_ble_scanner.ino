// Purple Pocket ESP32 BLE sensor. One JSON line per advertisement at 115200 baud, plus a heartbeat per scan.
// Plug the ESP32 into a Pi USB port (appears as /dev/ttyUSB0 or /dev/ttyACM0; set "esp32_port" in config.json).
// Built for the Arduino-ESP32 core 2.0.x with the built-in BLE library. Works on ESP32 WROOM-32 and S3 (BLE only on C3).
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>

BLEScan* scan;

class CB : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice d) {
    Serial.print("{\"mac\":\""); Serial.print(d.getAddress().toString().c_str());
    Serial.print("\",\"type\":"); Serial.print((int)d.getAddressType());   // 0 = public (stable), 1+ = random
    Serial.print(",\"rssi\":"); Serial.print(d.getRSSI());
    if (d.haveName()) { Serial.print(",\"name\":\""); Serial.print(d.getName().c_str()); Serial.print("\""); }
    if (d.haveManufacturerData()) {
      std::string m = d.getManufacturerData();
      Serial.print(",\"mfr\":\"");
      for (size_t i = 0; i < m.size() && i < 8; i++) Serial.printf("%02x", (uint8_t)m[i]);
      Serial.print("\"");
    }
    if (d.haveServiceUUID()) { Serial.print(",\"uuid\":\""); Serial.print(d.getServiceUUID().toString().c_str()); Serial.print("\""); }
    Serial.println("}");
  }
};

void setup() {
  Serial.begin(115200);
  BLEDevice::init("");
  scan = BLEDevice::getScan();
  scan->setAdvertisedDeviceCallbacks(new CB(), true);
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
}

void loop() {
  scan->start(5, false);
  scan->clearResults();
  Serial.println("{\"hb\":1}");
}
