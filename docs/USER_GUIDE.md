# Zenith VPN Firewall user guide

Zenith uses a VPN you already have. Start with one app you can safely test. Hover over a control, focus it with Tab, or tap an information icon for help. Press Escape to dismiss a tip.

## Choose your VPN
1. Connect in your VPN provider’s app, then open ZenithVPN.exe. If Windows asks, approve the engine start.
2. In Overview, open Primary VPN at the top. Choose your connected provider by name. If it is missing, select the circular refresh arrow and check again.
3. Choose a specific VPN if only that one should be used. Auto can select a different available tunnel. Wi-Fi and Ethernet are ordinary connections.
4. Leave Global Lock off to protect just the apps and sites you select. Turning it on can interrupt internet access for the entire computer.

## Lock an app and its helpers
1. Open Applications and select Lock an app. Choose Running or Installed and search for the app. If it is missing, use Browse .exe.
2. Tick the boxes beside one or more apps. Leave the whole-folder option on for helpers stored with the app. Avoid shared folders that contain unrelated programs.
3. Select the button that shows how many apps you are locking to the VPN. If you used Browse .exe, choose VPN Only and Primary VPN, enable Lock programs it starts, then select Save Rule.
4. Check that the rule is on and Child apps is enabled. This covers programs the app launches, such as a terminal or Git, even outside its folder. It requires the engine and WinDivert to be running.
5. Reopen the app before testing. Chrome profiles that share one installation share its rule. Add a separate rule for each different installation.

## Understand the rule options
1. VPN Only lets a matching app use its selected VPN. If that VPN goes offline, expect the app to lose internet access. Local network access is a separate option.
2. A rule set to Primary VPN follows the picker at the top. A named VPN on a rule stays fixed when you change the primary selection.
3. Direct Bypass requests a connection outside the VPN and can expose your usual public IP. Allow follows normal routing. Ask prompts you for a decision.
4. Block WAN stops internet access and can allow local devices. Block All also blocks local network access. LAN means nearby devices such as printers.
5. To pause one rule, use its switch. To remove it, use the trash button. Other rules or Global Lock may still apply.

## Protect a website
1. Open Websites & IPs. Enter a domain such as example.com without https:// or a page path. Enter *.example.com separately for subdomains.
2. Select VPN Only, choose the VPN, then select Add. Check the rule is enabled and reopen the site.
3. Shared addresses, cached lookups and encrypted names can prevent matching. For sensitive browsing, lock the browser in Applications. A website exception cannot override a stricter app lock.

## Check that protection works
1. In Leak Audit, select Run Audit. Check the VPN is reachable and the firewall is active. This test contacts an external IP service through available connections, including ordinary networks.
2. Check the public IP inside the locked browser using a trusted IP-checking site. Compare it with your VPN provider’s reported exit address. The audit alone cannot verify every app.
3. For an optional drop test, close sensitive sessions first. Disconnect the VPN briefly and refresh the test page. It should stop loading. Reconnect and try again.
4. If the page still loads with your usual public IP, stop using that app. Check its executable path, rule switch and chosen VPN before trying again.

## Find out why an app is offline
1. Check the VPN provider’s app first. Reconnect, refresh the VPN list in Zenith and check the rule’s own VPN selection.
2. If Zenith shows Disconnected, select Start Engine and approve the Windows prompt. If protection remains unverified, avoid sensitive activity and run Leak Audit.
3. Open Live Monitor and search for the app. A blocked connection can mean its VPN is offline. Pausing the list only pauses the display.
4. If everything is offline, check Global Lock, the default for unlisted apps and your VPN provider’s network lock. Reconnect the intended VPN before changing protection.

## Keep rules after restart and back them up
1. In Settings, choose Export .json and save a private backup. Import .json replaces the current settings and rules. Only import a file you trust.
2. To keep protection running after restart, keep Zenith in a trusted permanent folder and choose Install Service. Confirm that Settings shows Service Running.
3. Before moving or removing Zenith, back up the rules, close sensitive apps, select Uninstall Service and confirm that it stopped. Exit Zenith before moving the folder.
