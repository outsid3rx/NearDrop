# Experimental BLE receiver on macOS

Select **Receive via BLE for 2 minutes** in the status menu. The Mac advertises its name to nearby devices until a central subscribes or the two-minute window ends. During a session the idle timer resets on each write. Use **Stop BLE reception** to end it early. Bonjour continues independently.

To test discovery, open Quick Share on Android while the phone is disconnected from the home network. Leave the QR screen closed. Use a small test file. Verify the PIN on both devices before accepting. A service read means a nearby central queried the slot. It does not identify that central or prove the Mac was listed. The final local connection status indicates that Weave data reached the local listener. Verify the downloaded bytes separately.

The receiver uses one FEF3 service with a 20-character URL-safe Base64 header in the advertised local name, a readable slot and two Weave characteristics. This follows the [Google Apple implementation](https://github.com/google/nearby/blob/a972054ce945496b8c549a2143f43ebaa6561325/internal/platform/implementation/apple/Mediums/BLE/GNCBLEGATTServer.m#L207-L245). See also the [Linux interoperability notes](https://github.com/martinalderson/rquickshare/blob/feat/ble-receiver-connect-back/docs/BLE_RECEIVER_DISCOVERY.md). An internal loopback connection passes framed bytes to the existing receiver for encryption, PIN verification and consent. The receiver offers an encrypted Wi-Fi LAN upgrade over BLE. This requires a reachable private IPv4 address on a local Ethernet or Wi-Fi interface (preferring en0). The invitation expires after 15 seconds. The phone must reconnect to the LAN itself. If it declines or never connects, data continues over BLE at reduced speed.

On a valid TCP introduction for the current peer, the receiver and phone drain the old channel, exchange acknowledgements and move the session to TCP without resetting its encryption keys or counters. An interrupted handoff after committing to the switch can require retrying the transfer. The app does not set up a Wi-Fi hotspot or change any Wi-Fi settings.

## Local checks

Run the following from the repository root with the Apple Swift toolchain. The first two tests need no radio or network.

```sh
swiftc NearDrop/BLEAdvertisement.swift Tests/BLEAdvertisementTests.swift -o /tmp/near-advert && /tmp/near-advert
swiftc NearDrop/BLEWeave.swift Tests/BLEWeaveTests.swift -o /tmp/near-weave && /tmp/near-weave
```

For the integration test set BUILD to a directory with Swift modules and static libraries for the pinned SwiftProtobuf, SwiftECC, ASN1 and BigInt dependencies. The test uses two loopback-only sockets, a simulated GATT link and a temporary receive directory.

```sh
swiftc -swift-version 5 -parse-as-library -I "$BUILD" -L "$BUILD" -D BLE_TRANSFER_TEST \
  -module-name NearbyShare NearbyShare/*.swift NearbyShare/Protobuf/*.swift \
  NearDrop/BLEWeave.swift NearDrop/BLEPipe.swift Tests/BLETransferTests.swift \
  -lSwiftECC -lASN1 -lBigInt -lSwiftProtobuf -o /tmp/near-transfer && /tmp/near-transfer && /tmp/near-transfer --upgrade && /tmp/near-transfer --decline
```
