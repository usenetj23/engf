# Uninstall eNGF

## Uninstall from the app

Choose **eNGF › Uninstall eNGF…**, or **Settings › General › Uninstall eNGF…**. macOS asks for your password to remove the filter extension. If you cancel, eNGF stays installed.

eNGF then removes its filter extension, the rules the extension saved and the key it sealed them with (in the System Keychain), the network filter and DNS proxy settings, the login item and its canary files, puts back the hosts file it changed (this can ask for your password again) and moves itself to the Trash. It also deletes the widget's data file. With **Keep rules and history** off, your data folder goes to the Trash as well and eNGF's keys in your Keychain (API keys, also those of AI providers, feed passwords, the keys of encrypted sync, the seal of the setup at quit and the key that seals evidence) are deleted. If the filter extension was not running at the time, or could not remove its folder, its key stays: when `security find-generic-password -s io.github.usenetj23.engf.at-rest -a configuration /Library/Keychains/System.keychain` still finds it after uninstalling, delete it with the command in step 4. A folder you sync rules through is left as it is.

The steps below do the same by hand, for when the app no longer opens.

## 1. Quit eNGF

Choose **Quit eNGF** from the menu bar icon or the eNGF menu. Rules keep applying while eNGF is closed, until the filter extension is removed in the next step.

## 2. Remove the app and its filter extension

1. Open **Applications** in Finder and drag **eNGF** to the Trash.
2. macOS says eNGF has a system extension and asks for your password to remove it. Confirm.

The filter extension is now removed, and eNGF no longer filters or monitors anything.

## 3. Remove the network filter and login item

macOS usually removes these with the extension. Check that they are gone:

- **System Settings › Network › Filters**: if eNGF is still listed, select it and remove it.
- **System Settings › General › Login Items & Extensions**: if eNGF is listed under **Open at Login**, select it and click **−**.

## 4. Delete your rules and history (optional)

Skip this step if you want to keep your rules for a later reinstall.

In Finder, choose **Go › Go to Folder…** and move each of these to the Trash if it exists:

| Location | What it holds |
| --- | --- |
| `~/Library/Application Support/eNGF` | Rules, profiles, blocklists, history, copies of the setup and downloaded GeoIP databases |
| `~/Library/Preferences/io.github.usenetj23.engf.app.plist` | Preferences |
| `~/Library/Caches/io.github.usenetj23.engf.app` | Caches |
| `~/Library/Caches/io.github.usenetj23.engf.app.sparkle` | Update downloads |
| `~/Library/HTTPStorages/io.github.usenetj23.engf.app` | Network cache |
| `~/Library/HTTPStorages/io.github.usenetj23.engf.app.binarycookies` | Network cookies |
| `~/Library/Group Containers/<team>.io.github.usenetj23.engf.app/widget-snapshot.json` | What the widget shows: app names, traffic, the profile and the last finding |

The filter extension saved its own copy of your rules in `/Library/Application Support/io.github.usenetj23.engf.app.filter`, and the Endpoint Security extension its policy in `/Library/Application Support/io.github.usenetj23.engf.app.endpoint`. Only an administrator can delete them. Go to `/Library/Application Support`, drag both folders to the Trash and enter your password.

eNGF keeps two keys in the Keychain under the name `io.github.usenetj23.engf.at-rest`: `evidence` in your login Keychain and `configuration` (the filter's) in the System Keychain. Open **Keychain Access**, search for `io.github.usenetj23.engf.at-rest` in both keychains and delete what it finds. API keys, feed passwords for blocklists, the keys of encrypted sync and the seal of the setup at quit are listed there under eNGF's name too.

Or remove everything from Terminal:

```bash
rm -rf ~/Library/Application\ Support/eNGF ~/Library/Caches/io.github.usenetj23.engf.app ~/Library/Caches/io.github.usenetj23.engf.app.sparkle ~/Library/HTTPStorages/io.github.usenetj23.engf.app ~/Library/HTTPStorages/io.github.usenetj23.engf.app.binarycookies
rm -f ~/Library/Group\ Containers/*.io.github.usenetj23.engf.app/widget-snapshot.json
defaults delete io.github.usenetj23.engf.app
security delete-generic-password -s io.github.usenetj23.engf.at-rest -a evidence
sudo security delete-generic-password -s io.github.usenetj23.engf.at-rest -a configuration /Library/Keychains/System.keychain
sudo rm -rf "/Library/Application Support/io.github.usenetj23.engf.app.filter" "/Library/Application Support/io.github.usenetj23.engf.app.endpoint"
```

## 5. Restart

Restart your Mac to make sure the old extension is no longer running. You can now install eNGF again.
