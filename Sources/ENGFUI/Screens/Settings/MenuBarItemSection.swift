import SwiftUI
import ENGFCore

struct MenuBarItemControls: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Picker(tr("Icon"), selection: model.setting(\.menuBarItem.icon)) {
            ForEach(MenuBarItemStyle.Icon.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .infoHelp(tr("The symbol in the menu bar item."), more: tr("Choose the eNGF mark or a symbol for the menu bar item. The icon shows alone, and beside the speed and the graph when the next switch is on."))
        Toggle(tr("Icon beside speed and graph"), isOn: model.setting(\.menuBarItem.iconWithValues))
            .infoHelp(tr("Keep the icon next to the speed and the graph instead of replacing it."), more: tr("By default the speed and the graph replace the icon. Turn this on to keep the icon in front of them."))
        Toggle(tr("Color the icon by state"), isOn: model.setting(\.menuBarItem.colorByState))
            .infoHelp(tr("Green when active, orange with alerts waiting, gray when paused or the filter is off, red in lockdown."), more: tr("Colors the icon by state: green while the filter is on, orange while alerts wait for an answer, gray while protection is paused or the filter is off, and red during lockdown. Off, the icon follows the menu bar's text color."))
        Picker(tr("Speed shows"), selection: model.setting(\.menuBarItem.speedDirection)) {
            ForEach(MenuBarItemStyle.Direction.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .infoHelp(tr("Show upload, download or both in the speed part."), more: tr("Chooses which rates the speed part shows. With one direction an arrow tells which it is. The unit follows the Speeds setting in the App section."))
        Picker(tr("Speed layout"), selection: model.setting(\.menuBarItem.speedLayout)) {
            ForEach(MenuBarItemStyle.SpeedLayout.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .infoHelp(tr("Stack upload over download, or put both on one line."), more: tr("Stacked puts upload over download in a narrow item. Inline puts both on one line with arrows, which is wider."))
        Picker(tr("Speed color"), selection: model.setting(\.menuBarItem.speedColor)) {
            ForEach(MenuBarItemStyle.GraphColor.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .disabled(!model.settings.menuBarItem.speed)
        .infoHelp(tr("Draw the speed in the upload and download colors, or in the menu bar's text color."), more: tr("Colored draws the upload speed in orange and the download speed in blue, as in the graph. Monochrome draws both in the menu bar's text color."))
        Toggle(tr("Fixed width"), isOn: model.setting(\.menuBarItem.fixedWidth))
            .infoHelp(tr("Keep the item the same width so the menu bar does not jump."), more: tr("On, every part keeps one width whatever the numbers, so the icons next to the item stay in place. Off, the item is as wide as its text, which is more compact but moves as the numbers change."))
        Group {
            Picker(tr("Graph color"), selection: model.setting(\.menuBarItem.graphColor)) {
                ForEach(MenuBarItemStyle.GraphColor.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .infoHelp(tr("Draw the graph in the upload and download colors, or in the menu bar's text color."), more: tr("Colored draws upload in orange and download in blue. Monochrome draws the graph in the menu bar's text color, like other menu bar icons."))
            Picker(tr("Graph scale"), selection: model.setting(\.menuBarItem.graphScale)) {
                ForEach(MenuBarItemStyle.GraphScale.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .disabled(model.settings.menuBarItem.graph == .meter)
            .infoHelp(tr("Scale the graph to its highest bar, or to the average of the bars shown."), more: tr("Peak makes the highest bar full height. Average keeps the usual traffic at a quarter of the height, so steady traffic stays low and a sudden download shows as a full bar."))
            Picker(tr("Graph rows"), selection: model.setting(\.menuBarItem.graphRows)) {
                ForEach(MenuBarItemStyle.GraphRows.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("Draw upload over download, or all traffic in one row."), more: tr("Upload and download draws two rows, upload above download. Combined draws the sum of both in one row of full height."))
        }
        .disabled(model.settings.menuBarItem.graph == .none)
        Picker(tr("Update every"), selection: model.setting(\.menuBarItem.updateSeconds)) {
            ForEach(MenuBarItemStyle.updateChoices, id: \.self) { Text($0 < 60 ? tr("\($0) s") : tr("\($0 / 60) min")).tag($0) }
        }
        .infoHelp(tr("How often the speed and the graph update."), more: tr("Seconds between updates of the speed and the graph in the menu bar item. A longer time is calmer to read and redraws the item less often. The graph keeps its last 30 updates, so at 1 minute it covers half an hour."))
        Picker(tr("Rate shown"), selection: model.setting(\.menuBarItem.sampling)) {
            ForEach(MenuBarItemStyle.Sampling.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .infoHelp(tr("Show the rate of the last second, or the average since the previous update."), more: tr("Last second shows the rate of the second before each update. Average of interval shows the average rate over the whole time between updates, for the speed and for each sample of the graph, so nothing between updates is missed."))
        markPicker(tr("Flash when blocked"), \.menuBarItem.blockedFlash)
            .infoHelp(tr("Flash the item when eNGF blocks a connection."), more: tr("Lights the whole item for a second when a connection is blocked, in gray or in red. While connections are blocked all the time it goes on and off."))
        markPicker(tr("Silent mode symbol"), \.menuBarItem.silentMark)
            .infoHelp(tr("Show the mode's symbol only in Silent Allow and Silent Deny."), more: tr("Adds a symbol while the operating mode is Silent Allow or Silent Deny, as a reminder that eNGF decides without asking. Unavailable while Operating mode is on, which shows the symbol of every mode."))
            .disabled(model.settings.menuBarItem.mode)
        markPicker(tr("Filter off warning"), \.menuBarItem.filterOffMark)
            .infoHelp(tr("Show a warning triangle while the network filter is off."), more: tr("Adds a warning triangle to the item while the network filter is off and eNGF blocks nothing, also when it only monitors."))
        Toggle(tr("Alerts waiting"), isOn: model.setting(\.menuBarItem.alertBadge))
            .infoHelp(tr("Show how many alerts wait for an answer."), more: tr("Adds a badge with the number of connection alerts that wait for an answer. It shows nothing while none wait."))
        Toggle(tr("Profile name"), isOn: model.setting(\.menuBarItem.profileName))
            .infoHelp(tr("Show the active profile, shortened to 8 characters."), more: tr("Adds the name of the active profile to the menu bar item, cut to 8 characters."))
    }

    private func markPicker(_ title: String, _ mark: WritableKeyPath<AppSettings, MenuBarItemStyle.Mark>) -> some View {
        Picker(title, selection: model.setting(mark)) {
            ForEach(MenuBarItemStyle.Mark.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
    }
}
