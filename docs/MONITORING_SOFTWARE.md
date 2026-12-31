# Monitoring software eNGF names

When a program belongs to known endpoint monitoring or management software, its details in Applications and the connection
question say what it is and what software of this kind can do, which is not what the program does on this Mac. The list is in `rust/src/monitors.rs`; a test there fails when
an entry is missing here.

- A program is told by the team that signed it, with a valid Developer ID signature; a development certificate does not count.
  A name can be copied, a signature cannot. Whether the certificate was revoked since is not looked up.
  A team that signs other programs too needs an identifier as well: the entry covers that identifier and those below it
  (`com.jamf.protect` and `com.jamf.protect.security-extension`).
- It is information. eNGF raises no finding, changes no rule and gives no advice about these programs. On a Mac that belongs to an
  organization, blocking them can break its rules: ask whoever manages the Mac first.
- Not being named means nothing: the list is short, and an entry whose team no source confirms is left out.

Sources were read on 2026-12-29. "Vendor" is the maker's own documentation or repository, "others" a guide or configuration
profile that somebody else published. The idea comes from [watchcheck](https://github.com/derkcc/watchcheck) (MIT); neither its texts nor its
data are used.

| Product | Team | Identifier | Kind | Source |
|---|---|---|---|---|
| 1Password Device Trust (Kolide) | `X98UFR7HA3` | `com.kolide.agent` | Inventory | [vendor](https://support.1password.com/device-trust-macos-deployment-guide/) |
| Bitdefender Endpoint Security | `GUNFMW623Y` | `com.bitdefender.EndpointSecurityforMac` | Endpoint protection | [vendor](https://bitdefender.com/business/support/en/77211-157540-bitdefender-system-extension-blocked-on-macos-high-sierra--10-13--and-later.html), [others](https://help.scalefusion.com/docs/configuring-bitdefender-on-macos-with-scalefusion) |
| Bitdefender Endpoint Security | `GUNFMW623Y` | `com.bitdefender.epsecurity` | Endpoint protection | [vendor](https://bitdefender.com/business/support/en/77211-157540-bitdefender-system-extension-blocked-on-macos-high-sierra--10-13--and-later.html), [others](https://help.scalefusion.com/docs/configuring-bitdefender-on-macos-with-scalefusion) |
| Carbon Black | `7AGZNQ2S2T` | any | Endpoint protection | [others](https://github.com/ducksrfr/mac_admin/blob/master/profiles/PPPC-Carbon-Black.mobileconfig) |
| Cisco Secure Client | `DE8Y96K9QP` | `com.cisco.secureclient` | Secure access, web filter | [vendor](https://github.com/cisco-ai-defense/defenseclaw/blob/main/internal/config/managed.go) |
| Cisco Secure Client (AnyConnect) | `DE8Y96K9QP` | `com.cisco.anyconnect` | Secure access, web filter | [vendor](https://documentation.meraki.com/SM/Deployment_Guides/Cisco_Security_Applications_with_Systems_Manager_for_Hybrid_Home_Office_Work_Deployments) |
| Cortex XDR | `PXPZ95SK77` | `com.paloaltonetworks.cortex` | Endpoint protection | [vendor](https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.1/cortex-xdr-agent-for-macos/install-the-cortex-xdr-agent-for-mac/install-the-cortex-xdr-agent-using-jamf) |
| Cortex XDR | `PXPZ95SK77` | `com.paloaltonetworks.traps` | Endpoint protection | [vendor](https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.1/cortex-xdr-agent-for-macos/install-the-cortex-xdr-agent-for-mac/install-the-cortex-xdr-agent-using-jamf) |
| Cortex XDR | `PXPZ95SK77` | `com.paloaltonetworks.traps-agent` | Endpoint protection | [vendor](https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.1/cortex-xdr-agent-for-macos/install-the-cortex-xdr-agent-for-mac/install-the-cortex-xdr-agent-using-jamf) |
| CrowdStrike Falcon | `X9E956P446` | any | Endpoint protection | [others](https://www.hexnode.com/mobile-device-management/help/how-to-deploy-crowdstrike-falcon-sensor-to-your-mac-devices-using-hexnode-uem.md), [others](https://www.ninjaone.com/docs/apple-macos-custom-payloads/macos-mdm-crowdstrike-falcon-configuration/) |
| Elastic Agent | `2BT3HPN62Z` | `co.elastic.elastic-agent` | Endpoint protection | [vendor](https://www.elastic.co/docs/solutions/security/configure-elastic-defend/deploy-on-macos-with-mdm) |
| Elastic Defend | `2BT3HPN62Z` | `co.elastic.endpoint` | Endpoint protection | [vendor](https://www.elastic.co/docs/solutions/security/configure-elastic-defend/deploy-on-macos-with-mdm) |
| Elastic Defend | `2BT3HPN62Z` | `co.elastic.systemextension` | Endpoint protection | [vendor](https://www.elastic.co/docs/solutions/security/configure-elastic-defend/deploy-on-macos-with-mdm) |
| ESET Endpoint Security | `P8DQRXPVLP` | `com.eset.ees` | Endpoint protection | [vendor](https://support.eset.com/kb8712) |
| ESET Endpoint Security | `P8DQRXPVLP` | `com.eset.endpoint` | Endpoint protection | [vendor](https://support.eset.com/kb8712) |
| Fleet | `8VBZ3948LU` | any | Device management | [vendor](https://github.com/fleetdm/fleet/blob/main/articles/deploying-apple-account-provisioning-with-fleet.md), [vendor](https://github.com/fleetdm/fleet/blob/main/pkg/profilegenerator/eval/cases_data.go) |
| Forcepoint | `C489D5E8E8` | `com.forcepoint.ne` | Data loss prevention | [vendor](https://help.forcepoint.com/F1E/en-us/v24/ep_install/guid-5a71c8af-0084-46bd-965e-bba1250a0bd0.html) |
| Forcepoint | `C489D5E8E8` | `com.forcepoint.ne-app` | Data loss prevention | [vendor](https://help.forcepoint.com/F1E/en-us/v24/ep_install/guid-5a71c8af-0084-46bd-965e-bba1250a0bd0.html) |
| Forcepoint | `C489D5E8E8` | `com.forcepoint.proxyne` | Data loss prevention | [vendor](https://help.forcepoint.com/F1E/en-us/v24/ep_install/guid-5a71c8af-0084-46bd-965e-bba1250a0bd0.html) |
| Forcepoint Neo | `4388XWHPGW` | `com.forcepoint.neo` | Data loss prevention | [vendor](https://help.forcepoint.com/dup/install/macOS-jamf/guid-3318b55f-776e-4e57-a612-c4c1f2976bf6.html) |
| FortiClient | `AH4XFXJ7DK` | `com.fortinet.FortiClient` | Secure access, web filter | [vendor](https://docs2.fortinet.com/document/forticlient/7.2.0/workspace-one-deployment-guide/798709/creating-a-configuration-profile-for-forticlient) |
| FortiClient | `AH4XFXJ7DK` | `com.fortinet.forticlient` | Secure access, web filter | [vendor](https://docs2.fortinet.com/document/forticlient/7.2.0/workspace-one-deployment-guide/798709/creating-a-configuration-profile-for-forticlient) |
| GlobalProtect | `PXPZ95SK77` | `com.paloaltonetworks.GlobalProtect` | Secure access, web filter | [vendor](https://docs.paloaltonetworks.com/globalprotect/10-1/globalprotect-admin/mobile-endpoint-management/manage-the-globalprotect-app-using-jamf/manage-the-globalprotect-app-for-macos-using-jamf-pro/create-a-single-configuration-profile-for-the-globalprotect-app-for-macos) |
| Huntress | `7W6HQ9J9XA` | any | Endpoint protection | [vendor](https://github.com/huntresslabs/deployment-scripts/blob/main/macOS/HuntressSystemExtensionProfile.mobileconfig) |
| Iru (Kandji) | `P3FGV63VK7` | any | Device management | [vendor](https://github.com/kandji-inc/support/blob/main/Scripts/iru-finder-access/README.md) |
| Jamf Pro | `483DWKW443` | `com.jamf.management` | Device management | [others](https://community.jamf.com/general-discussions-2/jamf-wants-access-to-control-system-events-5149/index2.html) |
| Jamf Pro | `483DWKW443` | `com.jamfsoftware` | Device management | [others](https://community.jamf.com/general-discussions-2/jamf-wants-access-to-control-system-events-5149/index2.html) |
| Jamf Protect | `483DWKW443` | `com.jamf.protect` | Endpoint protection | [vendor](https://www.jamf.com/blog/system-extension-changes-in-sequoia/) |
| JumpCloud | `N985MXSH85` | `jumpcloud-agent` | Device management | [vendor](https://jumpcloud.com/support/grant-full-disk-access-permissions-to-the-jumpcloud-agent-for-macos) |
| JumpCloud | `N985MXSH85` | `jumpcloud-agent-updater-darwin` | Device management | [vendor](https://jumpcloud.com/support/grant-full-disk-access-permissions-to-the-jumpcloud-agent-for-macos) |
| JumpCloud | `B89LNTUADM` | `osqueryd` | Device management | [vendor](https://jumpcloud.com/support/grant-full-disk-access-permissions-to-the-jumpcloud-agent-for-macos) |
| ManageEngine Endpoint Central | `TZ824L8Y37` | `com.manageengine.protectord` | Device management | [vendor](https://www.manageengine.com/products/desktop-central/help/permissions-for-endpoint-central-agent-via-mdm.html) |
| ManageEngine Endpoint Central | `TZ824L8Y37` | `com.manageengine.appctrl` | Device management | [vendor](https://www.manageengine.com/products/desktop-central/help/permissions-for-endpoint-central-agent-via-mdm.html) |
| McAfee Endpoint Security | `GT8P3H7SPW` | `com.mcafee.Menulet` | Endpoint protection | [others](https://github.com/rtrouton/privacy_preferences_control_profiles/blob/master/Privacy%20Settings%20Whitelist%20-%20McAfee/64-bit%20McAfee/Unsigned/McAfee_All_Files_and_Notifications_v3.mobileconfig) |
| McAfee Endpoint Security | `GT8P3H7SPW` | `fmpd` | Endpoint protection | [others](https://github.com/rtrouton/privacy_preferences_control_profiles/blob/master/Privacy%20Settings%20Whitelist%20-%20McAfee/64-bit%20McAfee/Unsigned/McAfee_All_Files_and_Notifications_v3.mobileconfig) |
| McAfee Endpoint Security | `GT8P3H7SPW` | `VShieldScanner` | Endpoint protection | [others](https://github.com/rtrouton/privacy_preferences_control_profiles/blob/master/Privacy%20Settings%20Whitelist%20-%20McAfee/64-bit%20McAfee/Unsigned/McAfee_All_Files_and_Notifications_v3.mobileconfig) |
| McAfee Endpoint Security | `GT8P3H7SPW` | `VShieldService` | Endpoint protection | [others](https://github.com/rtrouton/privacy_preferences_control_profiles/blob/master/Privacy%20Settings%20Whitelist%20-%20McAfee/64-bit%20McAfee/Unsigned/McAfee_All_Files_and_Notifications_v3.mobileconfig) |
| McAfee Endpoint Security | `GT8P3H7SPW` | `VShieldTaskManager` | Endpoint protection | [others](https://github.com/rtrouton/privacy_preferences_control_profiles/blob/master/Privacy%20Settings%20Whitelist%20-%20McAfee/64-bit%20McAfee/Unsigned/McAfee_All_Files_and_Notifications_v3.mobileconfig) |
| Microsoft Defender | `UBF8T346G9` | `com.microsoft.wdav` | Endpoint protection | [vendor](https://learn.microsoft.com/en-us/defender-endpoint/mac-support-sys-ext) |
| Microsoft Intune | `UBF8T346G9` | `com.microsoft.intuneMDMAgent` | Device management | [vendor](https://github.com/microsoft/shell-intune-samples/blob/master/macOS/Config/Wallpaper/wallpaper-pppc.mobileconfig) |
| Microsoft Purview | `UBF8T346G9` | `com.microsoft.dlp` | Data loss prevention | [vendor](https://github.com/microsoft/mdatp-xplat/blob/master/macos/mobileconfig/profiles/fulldisk.mobileconfig) |
| Netskope Client | `24W52P9M7W` | `com.netskope.client` | Secure access, web filter | [vendor](https://docs.netskope.com/en/deploy-client-on-macos-using-jamf-pro) |
| Netskope Endpoint DLP | `24W52P9M7W` | `com.netskope.epdlp` | Data loss prevention | [vendor](https://docs.netskope.com/en/deploy-client-on-macos-using-jamf-pro) |
| osquery | `3522FA9PXF` | `io.osquery` | Inventory | [others](https://blog.trailofbits.com/2021/11/10/announcing-osquery-5-now-with-endpointsecurity-on-macos/) |
| Prisma Access Agent | `PXPZ95SK77` | `com.paloaltonetworks.pang` | Secure access, web filter | [vendor](https://docs.paloaltonetworks.com/prisma-agent/administration/deploy-prisma-agents/deploy-prisma-agents-using-jamf-pro/deploy-agents-to-macos-endpoints-using-jamf/create-a-prisma-agent-configuration-profile-in-jamf-pro) |
| Rapid7 Insight Agent | `UL6CGN7MAL` | `bootstrap` | Inventory | [vendor](https://docs.rapid7.com/insight-agent/mac-installation/) |
| SentinelOne | `4AYE5J54KN` | any | Endpoint protection | [others](https://support.guardz.com/en/articles/10324412-installing-sentinelone-macos-agents-with-mdm-tools), [others](https://www.hexnode.com/mobile-device-management/help/deploy-sentinelone-on-macos-devices-using-hexnode-uem.md) |
| Sophos Endpoint | `2H5GFH3774` | `com.sophos.endpoint` | Endpoint protection | [vendor](https://doc.sophos.com/central/customer/help/en-us/PeopleAndDevices/ProtectDevices/EndpointProtection/MacCheckSecurityPermissions/) |
| Symantec Endpoint Protection | `9PTGMPNXZ2` | `com.symantec.sep` | Endpoint protection | [others](https://support.jamf.com/en/articles/11021267-locate-identifier-and-team-identifier) |
| Teramind | `BMTZWHQN7F` | any | Activity monitoring | [vendor](https://kb.teramind.co/en/articles/8791090-how-to-install-the-mac-agent-remotely-using-jamf) |
| Trellix Endpoint Security | `P2BNL68L2C` | `com.trellix.endpointsecurity` | Endpoint protection | [vendor](https://success.skyhighsecurity.com/Skyhigh_Client_Proxy/Installation_Guide/03_Install_or_Upgrade_the_Software/09_Silently_Installing_SCP_4.6.x_using_MDM_%28macOS%29) |
| Trend Micro Apex One | `E8P47U2H32` | `com.trendmicro.icore` | Endpoint protection | [vendor](https://success.trendmicro.com/en-US/solution/KA-0011072/) |
| Workspace ONE Intelligent Hub | `S2ZMFGQM93` | `com.vmware.hub` | Device management | [vendor](https://github.com/euc-oss/euc-samples/blob/main/UEM-Samples/Profiles/macOS/Fall-2022/macOS_Login_and_Background_Item_Management.md) |
| Zscaler Client Connector | `PCBCQZJ7S7` | any | Secure access, web filter | [others](https://fleetdm.com/guides/deploy-zscaler-client-connector) |

## Left out

No source with the team was found for these, or it could not be opened, so eNGF does not name them: Addigy, Check Point Harmony, Code42
(Mimecast Incydr), Cybereason, Cylance, Symantec Web Security Service, Microsoft Company Portal, Mosyle, Proofpoint, the Symantec DLP agent, Tanium, ThreatDown (Malwarebytes) and Chinese
products (Qi An Xin, 360, Sangfor, Tencent iOA, Feilian, IP-guard). An entry is welcome with a link to the vendor's
documentation or a published configuration profile that names the team.
