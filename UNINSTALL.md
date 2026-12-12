# Uninstall eNGF

## Uninstall from the app

Choose **eNGF › Uninstall eNGF…**, or **Settings › General › Uninstall eNGF…**. macOS asks for your password to remove the filter extension. If you cancel, eNGF stays installed.

eNGF then removes its filter extension, the rules the extension saved, the network filter and DNS proxy settings, the login item and its canary files, puts back the hosts file it changed (this can ask for your password again) and moves itself to the Trash. With **Keep rules and history** off, your data folder goes to the Trash as well and eNGF's keys are deleted from the Keychain. A folder you sync rules through is left as it is.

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
| `~/Library/Application Support/eNGF` | Rules, profiles, blocklists, history and downloaded GeoIP databases |
| `~/Library/Preferences/io.github.usenetj23.engf.app.plist` | Preferences |
| `~/Library/Caches/io.github.usenetj23.engf.app` | Caches |
| `~/Library/Caches/io.github.usenetj23.engf.app.sparkle` | Update downloads |
| `~/Library/HTTPStorages/io.github.usenetj23.engf.app` | Network cache |
| `~/Library/HTTPStorages/io.github.usenetj23.engf.app.binarycookies` | Network cookies |

The filter extension saved its own copy of your rules in `/Library/Application Support/io.github.usenetj23.engf.app.filter`. Only an administrator can delete it. Go to `/Library/Application Support`, drag the `io.github.usenetj23.engf.app.filter` folder to the Trash and enter your password.

Or remove everything from Terminal:

```bash
rm -rf ~/Library/Application\ Support/eNGF ~/Library/Caches/io.github.usenetj23.engf.app ~/Library/Caches/io.github.usenetj23.engf.app.sparkle ~/Library/HTTPStorages/io.github.usenetj23.engf.app ~/Library/HTTPStorages/io.github.usenetj23.engf.app.binarycookies
defaults delete io.github.usenetj23.engf.app
sudo rm -rf "/Library/Application Support/io.github.usenetj23.engf.app.filter"
```

## 5. Restart

Restart your Mac to make sure the old extension is no longer running. You can now install eNGF again.
