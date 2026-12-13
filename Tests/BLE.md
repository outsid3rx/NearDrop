# Experimental BLE receiver on macOS

Select **Receive via BLE for 2 minutes** in the status menu. The Mac advertises its name to nearby devices until a central subscribes or the two-minute window ends. After a session ends or switches to Wi-Fi, advertising resumes for the rest of the original two-minute window. A transfer already using BLE can continue beyond that deadline. During an active session the idle timer resets on each write. Use **Stop BLE reception** to end it early. Bonjour continues independently.

To test discovery, open Quick Share on Android while the phone is disconnected from the home network. Leave the QR screen closed. Use a small test file. Verify the PIN on both devices before accepting. A service read means a nearby central queried the slot. It does not identify that central or prove the Mac was listed. The final local connection status indicates that Weave data reached the local listener. Verify the downloaded bytes separately.

The receiver uses one FEF3 service with a 20-character URL-safe Base64 header in the advertised local name, a readable slot and two Weave characteristics. This follows the [Google Apple implementation](https://github.com/google/nearby/blob/a972054ce945496b8c549a2143f43ebaa6561325/internal/platform/implementation/apple/Mediums/BLE/GNCBLEGATTServer.m#L207-L245). See also the [Linux interoperability notes](https://github.com/martinalderson/rquickshare/blob/feat/ble-receiver-connect-back/docs/BLE_RECEIVER_DISCOVERY.md). An internal loopback connection passes framed bytes to the existing receiver for encryption, PIN verification and consent. The receiver offers an encrypted Wi-Fi LAN upgrade over BLE. This requires a reachable private IPv4 address on a local Ethernet or Wi-Fi interface (preferring en0). The invitation expires after 15 seconds. The phone must reconnect to the LAN itself. If the phone declines before the channel handoff starts, the Mac offers a new port once after five seconds while the BLE transfer continues. A second refusal or a timeout leaves the session on BLE. No retry is made once either side has sent its last-write marker.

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


## Trusted senders

Send a small file and compare the PINs. Select **Accept and trust** only for your own or another trusted device. This action is available when the file introduction follows a usable P-256 sender signature. Alternatively, select **Accept**, wait for the successful download and use **Trust … (PIN …)** in the main menu within five minutes. Confirm that the PIN matches the accepted session. This short-lived menu item only refers to the latest manually accepted file transfer and disappears on app restart. **Trusted devices** shows saved entries. Start a fresh session and check that another file arrives without a prompt. Delete the entry with **Forget** and check that the next transfer asks again. Text and URL transfers always require confirmation.

The implementation follows [Google Nearby's sender signature format](https://github.com/google/nearby/blob/a972054ce945496b8c549a2143f43ebaa6561325/sharing/paired_key_verification_runner.cc#L271-L316). On enrollment, SEC 1 public key recovery yields candidate public keys for the signed UKEY2 session. A later transfer must carry a signature over the fresh session token that verifies under exactly one saved candidate. The app keeps that matching key. This establishes continuity after the user checks the first PIN. It does not establish a Google account identity. Only display names, record IDs and public keys are persisted in local preferences. A missing signature, a changed key or an unknown device requires manual consent again.

Run these additional checks after building the integration test above.

```sh
/tmp/near-transfer --signed
/tmp/near-transfer --signed --retry
/tmp/near-transfer --signed --retry --decline
swiftc -swift-version 5 -parse-as-library -I "$BUILD" -L "$BUILD" -D TRUST_TEST \
  NearbyShare/SenderProof.swift NearDrop/TrustedSenders.swift Tests/TrustedSendersTests.swift \
  -lSwiftECC -lASN1 -lBigInt -o /tmp/near-trust && /tmp/near-trust
```
