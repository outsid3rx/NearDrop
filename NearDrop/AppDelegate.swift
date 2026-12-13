//
//  AppDelegate.swift
//  NearDrop
//
//  Created by Grishka on 08.04.2023.
//

import Cocoa
import UserNotifications
import NearbyShare
import os.log

@main
class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate, MainAppDelegate{
	private var statusItem:NSStatusItem?
	private var bleReceiver: BLEReceiver?
	private let bleStatus = NSMenuItem(title: "", action: nil, keyEquivalent: "")
	private let bleStart = NSLocalizedString("BLEStart", value: "Receive via BLE for 2 minutes", comment: "")
	private let trustedSenders = TrustedSenders()
	private let trustedMenu = NSMenu()
	private var enrollAfterSuccess = Set<String>()
	private var acceptedOnce = Set<String>()
	private let recentItem = NSMenuItem(title: "", action: #selector(trustRecent), keyEquivalent: "")
	private var recent: (id: String, name: String, proof: SenderProof, expires: TimeInterval)?
	private var bleWindowEnds: TimeInterval = 0
	private var rearmBLE: DispatchWorkItem?
	private var activeIncomingTransfers:[String:TransferInfo]=[:]

    func applicationDidFinishLaunching(_ aNotification: Notification) {
		let menu=NSMenu()
		menu.addItem(withTitle: NSLocalizedString("VisibleToEveryone", value: "Visible to everyone", comment: ""), action: nil, keyEquivalent: "")
		menu.addItem(withTitle: String(format: NSLocalizedString("DeviceName", value: "Device name: %@", comment: ""), arguments: [Host.current().localizedName!]), action: nil, keyEquivalent: "")
		let status = menu.addItem(withTitle: NSLocalizedString("StartingReceiver", value: "Starting receiver…", comment: ""), action: nil, keyEquivalent: "")
		NearbyConnectionManager.shared.onVisibilityChange = { [weak status] state in
			switch state {
			case .publishing:
				status?.title = NSLocalizedString("Publishing", value: "Publishing via Bonjour…", comment: "")
			case .published:
				status?.title = NSLocalizedString("Published", value: "Published via Bonjour", comment: "")
			case .unavailable:
				status?.title = NSLocalizedString("NotPublished", value: "Bonjour service unavailable", comment: "")
			case .listenerFailed:
				status?.title = NSLocalizedString("ListenerFailed", value: "Receiver failed. Restart NearDrop.", comment: "")
			}
		}
		menu.addItem(NSMenuItem.separator())
		let refresh = menu.addItem(withTitle: NSLocalizedString("RefreshVisibility", value: "Refresh visibility", comment: ""), action: #selector(refreshVisibility), keyEquivalent: "")
		refresh.target = self
		let bleToggle = menu.addItem(withTitle: bleStart, action: #selector(toggleBLE(_:)), keyEquivalent: "")
		bleToggle.target = self
		bleStatus.isHidden = true
		menu.addItem(bleStatus)
		recentItem.target = self
		recentItem.isHidden = true
		menu.addItem(recentItem)
		let devices = menu.addItem(withTitle: NSLocalizedString("TrustedSenders", value: "Trusted devices", comment: ""), action: nil, keyEquivalent: "")
		devices.submenu = trustedMenu
		updateTrustedMenu()
		menu.addItem(NSMenuItem.separator())
		menu.addItem(withTitle: NSLocalizedString("Quit", value: "Quit NearDrop", comment: ""), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
		statusItem=NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
		statusItem?.button?.image=NSImage(named: "MenuBarIcon")
		statusItem?.menu=menu
		statusItem?.behavior = .removalAllowed
		
		let nc=UNUserNotificationCenter.current()
		nc.requestAuthorization(options: [.alert, .sound]) { granted, err in
			if !granted{
				DispatchQueue.main.async {
					self.showNotificationsDeniedAlert()
				}
			}
		}
		nc.delegate=self
		let incomingTransfersCategory=UNNotificationCategory(identifier: "INCOMING_TRANSFERS", actions: [
			UNNotificationAction(identifier: "ACCEPT", title: NSLocalizedString("Accept", comment: ""), options: UNNotificationActionOptions.authenticationRequired),
			UNNotificationAction(identifier: "DECLINE", title: NSLocalizedString("Decline", comment: ""))
		], intentIdentifiers: [])
		let trust = UNNotificationAction(identifier: "ACCEPT_TRUST", title: NSLocalizedString("AcceptTrust", value: "Accept and trust", comment: ""), options: .authenticationRequired)
		let trustCategory = UNNotificationCategory(identifier: "SIGNED_FILES",
			actions: [incomingTransfersCategory.actions[0], trust, incomingTransfersCategory.actions[1]], intentIdentifiers: [])
		let errorsCategory=UNNotificationCategory(identifier: "ERRORS", actions: [], intentIdentifiers: [])
		nc.setNotificationCategories([incomingTransfersCategory, trustCategory, errorsCategory])
		NearbyConnectionManager.shared.mainAppDelegate=self
		NearbyConnectionManager.shared.becomeVisible()
	}
	
	@objc private func toggleBLE(_ sender: NSMenuItem) {
		if bleReceiver != nil || rearmBLE != nil {
			bleWindowEnds = 0
			rearmBLE?.cancel()
			rearmBLE = nil
			bleReceiver?.stop()
			sender.title = bleStart
			bleStatus.isHidden = true
			return
		}
		bleWindowEnds = ProcessInfo.processInfo.systemUptime + 120
		startBLE(sender)
	}

	private func startBLE(_ sender: NSMenuItem) {
		let windowEnd = bleWindowEnds
		bleReceiver = BLEReceiver(windowEnd: windowEnd) { [weak self, weak sender] status, running in
			guard let self = self else { return }
			// Status messages contain no peer identifiers, PINs or filenames.
			os_log("NearDrop BLE %{public}@", type: .default, status)
			self.bleStatus.title = status
			self.bleStatus.isHidden = status.isEmpty
			sender?.title = running ? NSLocalizedString("BLEStop", value: "Stop BLE reception", comment: "") : self.bleStart
			guard !running else { return }
			let completed = self.bleReceiver?.canRearm == true
			self.bleReceiver = nil
			guard completed, windowEnd == self.bleWindowEnds,
			      ProcessInfo.processInfo.systemUptime + 1 < windowEnd else { return }
			sender?.title = NSLocalizedString("BLEStop", value: "Stop BLE reception", comment: "")
			let pending = DispatchWorkItem { [weak self, weak sender] in
				guard let self = self, let sender = sender, self.bleWindowEnds == windowEnd else { return }
				self.rearmBLE = nil
				if ProcessInfo.processInfo.systemUptime < windowEnd {
					self.startBLE(sender)
				} else {
					sender.title = self.bleStart
				}
			}
			self.rearmBLE = pending
			DispatchQueue.main.asyncAfter(deadline: .now() + 0.8, execute: pending)
		}
		bleReceiver?.start()
	}

	@objc private func refreshVisibility() {
		NearbyConnectionManager.shared.refreshVisibility()
	}

	func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
		statusItem?.isVisible=true
		return true
	}

    func applicationWillTerminate(_ aNotification: Notification) {
		bleWindowEnds = 0
		rearmBLE?.cancel()
		bleReceiver?.stop()
		UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        return true
    }
	
	func showNotificationsDeniedAlert(){
		let alert=NSAlert()
		alert.alertStyle = .critical
		alert.messageText=NSLocalizedString("NotificationsDenied.Title", value: "Notification Permission Required", comment: "")
		alert.informativeText=NSLocalizedString("NotificationsDenied.Message", value: "NearDrop needs to be able to display notifications for incoming file transfers. Please allow notifications in System Settings.", comment: "")
		alert.addButton(withTitle: NSLocalizedString("NotificationsDenied.OpenSettings", value: "Open settings", comment: ""))
		alert.addButton(withTitle: NSLocalizedString("Quit", value: "Quit NearDrop", comment: ""))
		let result=alert.runModal()
		if result==NSApplication.ModalResponse.alertFirstButtonReturn{
			NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.notifications")!)
		}else if result==NSApplication.ModalResponse.alertSecondButtonReturn{
			NSApplication.shared.terminate(nil)
		}
	}
	
	private func showRecent(_ info: TransferInfo, proof: SenderProof) {
		guard let pin = info.transfer.pinCode else { return }
		let id = info.transfer.id
		recent = (id, info.device.name, proof, ProcessInfo.processInfo.systemUptime + 300)
		let name = String(info.device.name.prefix(36)).components(separatedBy: .newlines).joined(separator: " ")
		recentItem.title = String(format: NSLocalizedString("TrustRecent", value: "Trust %@ (PIN %@)", comment: ""), name, pin)
		recentItem.isHidden = false
		DispatchQueue.main.asyncAfter(deadline: .now() + 300) { [weak self] in
			if self?.recent?.id == id { self?.clearRecent() }
		}
	}

	private func clearRecent() {
		recent = nil
		recentItem.isHidden = true
		recentItem.title = ""
	}

	@objc private func trustRecent() {
		guard let last = recent, ProcessInfo.processInfo.systemUptime < last.expires else { clearRecent(); return }
		let confirm = NSAlert()
		confirm.messageText = recentItem.title
		confirm.informativeText = NSLocalizedString("TrustDetails", value: "If the PIN matched on both devices, you can automatically receive files signed with this key. Links and text will still ask for permission.", comment: "")
		confirm.addButton(withTitle: NSLocalizedString("TrustAction", value: "Trust device", comment: ""))
		confirm.addButton(withTitle: NSLocalizedString("TrustCancel", value: "Cancel", comment: ""))
		confirm.buttons[0].keyEquivalent = ""
		confirm.buttons[1].keyEquivalent = "\r"
		NSApp.activate(ignoringOtherApps: true)
		guard confirm.runModal() == .alertFirstButtonReturn, recent?.id == last.id,
		      ProcessInfo.processInfo.systemUptime < last.expires else { return }
		trustedSenders.remember(name: last.name, proof: last.proof)
		clearRecent()
		updateTrustedMenu()
		os_log("NearDrop trust enrolled from menu", type: .default)
	}

	private func updateTrustedMenu() {
		trustedMenu.removeAllItems()
		let caption = trustedSenders.entries.isEmpty
			? NSLocalizedString("TrustEmpty", value: "No trusted devices", comment: "")
			: NSLocalizedString("TrustHelp", value: "Receive files silently while the signing key matches", comment: "")
		trustedMenu.addItem(withTitle: caption, action: nil, keyEquivalent: "")
		for entry in trustedSenders.entries {
			let title = String(format: NSLocalizedString("ForgetSender", value: "Forget %@", comment: ""), entry.name)
			let item = trustedMenu.addItem(withTitle: title, action: #selector(forgetSender(_:)), keyEquivalent: "")
			item.target = self
			item.representedObject = entry.id
		}
	}

	@objc private func forgetSender(_ item: NSMenuItem) {
		guard let id = item.representedObject as? UUID else { return }
		trustedSenders.forget(id)
		updateTrustedMenu()
	}

	func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler completionHandler: @escaping () -> Void) {
		DispatchQueue.main.async {
			defer { completionHandler() }
			guard let id = response.notification.request.content.userInfo["transferID"] as? String,
			      let info = self.activeIncomingTransfers[id] else { return }
			let trust = response.actionIdentifier == "ACCEPT_TRUST" && info.transfer.senderProof != nil
			let accept = response.actionIdentifier == "ACCEPT" || trust
			if trust { self.enrollAfterSuccess.insert(id) }
			else if accept { self.acceptedOnce.insert(id) }
			if !accept { self.activeIncomingTransfers.removeValue(forKey: id) }
			NearbyConnectionManager.shared.submitUserConsent(transferID: id, accept: accept)
		}
	}

	func obtainUserConsent(for transfer: TransferMetadata, from device: RemoteDeviceInfo) {
		activeIncomingTransfers[transfer.id] = TransferInfo(device: device, transfer: transfer)
		if trustedSenders.accepts(transfer.senderProof) {
			os_log("NearDrop trust verified, accepting files", type: .default)
			NearbyConnectionManager.shared.submitUserConsent(transferID: transfer.id, accept: true)
			return
		}
		if transfer.senderProof != nil {
			os_log("NearDrop trust enrollment available", type: .default)
		} else {
			os_log("NearDrop manual consent required, no eligible sender proof", type: .default)
		}
		let fileStr:String
		if let textTitle=transfer.textDescription{
			fileStr=textTitle
		}else if transfer.files.count==1{
			fileStr=transfer.files[0].name
		}else{
			fileStr=String.localizedStringWithFormat(NSLocalizedString("NFiles", value: "%d files", comment: ""), transfer.files.count)
		}
		let notificationContent=UNMutableNotificationContent()
		notificationContent.title="NearDrop"
		notificationContent.subtitle=String(format:NSLocalizedString("PinCode", value: "PIN: %@", comment: ""), arguments: [transfer.pinCode!])
		notificationContent.body=String(format: NSLocalizedString("DeviceSendingFiles", value: "%1$@ is sending you %2$@", comment: ""), arguments: [device.name, fileStr])
		notificationContent.sound = .default
		notificationContent.categoryIdentifier = transfer.senderProof == nil ? "INCOMING_TRANSFERS" : "SIGNED_FILES"
		notificationContent.userInfo=["transferID": transfer.id]
		if #available(macOS 11.0, *){
			NDNotificationCenterHackery.removeDefaultAction(notificationContent)
		}
		let notificationReq=UNNotificationRequest(identifier: "transfer_"+transfer.id, content: notificationContent, trigger: nil)
		UNUserNotificationCenter.current().add(notificationReq)
	}
	
	func incomingTransfer(id: String, didFinishWith error: Error?) {
		let enroll = enrollAfterSuccess.remove(id) != nil
		let manual = acceptedOnce.remove(id) != nil
		guard let transfer=self.activeIncomingTransfers[id] else {return}
		if error == nil && (manual || enroll) { clearRecent() }
		if manual, error == nil, let proof = transfer.transfer.senderProof {
			showRecent(transfer, proof: proof)
			os_log("NearDrop trust menu available", type: .default)
		}
		if enroll, error == nil, let proof = transfer.transfer.senderProof {
			trustedSenders.remember(name: transfer.device.name, proof: proof)
			updateTrustedMenu()
			os_log("NearDrop trust enrolled after file receipt", type: .default)
		}
		if let error=error{
			let notificationContent=UNMutableNotificationContent()
			notificationContent.title=String(format: NSLocalizedString("TransferError", value: "Failed to receive files from %@", comment: ""), arguments: [transfer.device.name])
			if let ne=(error as? NearbyError){
				switch ne{
				case .inputOutput:
					notificationContent.body="I/O Error";
				case .protocolError(_):
					notificationContent.body=NSLocalizedString("Error.Protocol", value: "Communication error", comment: "")
				case .requiredFieldMissing:
					notificationContent.body=NSLocalizedString("Error.Protocol", value: "Communication error", comment: "")
				case .ukey2:
					notificationContent.body=NSLocalizedString("Error.Crypto", value: "Encryption error", comment: "")
				case .canceled(reason: _):
					break; // can't happen for incoming transfers
				}
			}else{
				notificationContent.body=error.localizedDescription
			}
			notificationContent.categoryIdentifier="ERRORS"
			UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "transferError_"+id, content: notificationContent, trigger: nil))
		}
		UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["transfer_"+id])
		self.activeIncomingTransfers.removeValue(forKey: id)
	}
}

struct TransferInfo{
	let device:RemoteDeviceInfo
	let transfer:TransferMetadata
}
