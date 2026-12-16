import SwiftUI
import ENGFCore

struct MenuBarItemControls: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Picker("Icon", selection: model.setting(\.menuBarItem.icon)) {
            ForEach(MenuBarItemStyle.Icon.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .infoHelp("The symbol in the menu bar item.", more: "Choose the eNGF mark or a symbol for the menu bar item. The icon shows alone, and beside the speed and the graph when the next switch is on.")
        Toggle("Icon beside speed and graph", isOn: model.setting(\.menuBarItem.iconWithValues))
            .infoHelp("Keep the icon next to the speed and the graph instead of replacing it.", more: "By default the speed and the graph replace the icon. Turn this on to keep the icon in front of them.")
        Toggle("Color the icon by state", isOn: model.setting(\.menuBarItem.colorByState))
            .infoHelp("Green when active, orange with alerts waiting, grey when paused or the filter is off, red in lockdown.", more: "Colors the icon by state: green while the filter is on, orange while alerts wait for an answer, grey while protection is paused or the filter is off, and red during lockdown. Off, the icon follows the menu bar's text color.")
        Picker("Speed shows", selection: model.setting(\.menuBarItem.speedDirection)) {
            ForEach(MenuBarItemStyle.Direction.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .infoHelp("Show upload, download or both in the speed part.", more: "Chooses which rates the speed part shows. With one direction an arrow tells which it is. The unit follows the Speeds setting in the App section.")
        Picker("Speed layout", selection: model.setting(\.menuBarItem.speedLayout)) {
            ForEach(MenuBarItemStyle.SpeedLayout.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .infoHelp("Stack upload over download, or put both on one line.", more: "Stacked puts upload over download in a narrow item. Inline puts both on one line with arrows, which is wider.")
        Picker("Speed color", selection: model.setting(\.menuBarItem.speedColor)) {
            ForEach(MenuBarItemStyle.GraphColor.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .disabled(!model.settings.menuBarItem.speed)
        .infoHelp("Draw the speed in the upload and download colors, or in the menu bar's text color.", more: "Colored draws the upload speed in orange and the download speed in blue, as in the graph. Monochrome draws both in the menu bar's text color.")
        Toggle("Fixed width", isOn: model.setting(\.menuBarItem.fixedWidth))
            .infoHelp("Keep the item the same width so the menu bar does not jump.", more: "On, every part keeps one width whatever the numbers, so the icons next to the item stay in place. Off, the item is as wide as its text, which is more compact but moves as the numbers change.")
        Group {
            Picker("Graph color", selection: model.setting(\.menuBarItem.graphColor)) {
                ForEach(MenuBarItemStyle.GraphColor.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .infoHelp("Draw the graph in the upload and download colors, or in the menu bar's text color.", more: "Colored draws upload in orange and download in blue. Monochrome draws the graph in the menu bar's text color, like other menu bar icons.")
            Picker("Graph scale", selection: model.setting(\.menuBarItem.graphScale)) {
                ForEach(MenuBarItemStyle.GraphScale.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .disabled(model.settings.menuBarItem.graph == .meter)
            .infoHelp("Scale the graph to its highest bar, or to the average of the bars shown.", more: "Peak makes the highest bar full height. Average keeps the usual traffic at a quarter of the height, so steady traffic stays low and a sudden download shows as a full bar.")
            Picker("Graph rows", selection: model.setting(\.menuBarItem.graphRows)) {
                ForEach(MenuBarItemStyle.GraphRows.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp("Draw upload over download, or all traffic in one row.", more: "Upload and download draws two rows, upload above download. Combined draws the sum of both in one row of full height.")
        }
        .disabled(model.settings.menuBarItem.graph == .none)
        Picker("Update every", selection: model.setting(\.menuBarItem.updateSeconds)) {
            ForEach(MenuBarItemStyle.updateChoices, id: \.self) { Text($0 < 60 ? "\($0) s" : "\($0 / 60) min").tag($0) }
        }
        .infoHelp("How often the speed and the graph update.", more: "Seconds between updates of the speed and the graph in the menu bar item. A longer time is calmer to read and redraws the item less often. The graph keeps its last 30 updates, so at 1 minute it covers half an hour.")
        Picker("Rate shown", selection: model.setting(\.menuBarItem.sampling)) {
            ForEach(MenuBarItemStyle.Sampling.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .infoHelp("Show the rate of the last second, or the average since the previous update.", more: "Last second shows the rate of the second before each update. Average of interval shows the average rate over the whole time between updates, for the speed and for each sample of the graph, so nothing between updates is missed.")
        markPicker("Flash when blocked", \.menuBarItem.blockedFlash)
            .infoHelp("Flash the item when eNGF blocks a connection.", more: "Lights the whole item for a second when a connection is blocked, in grey or in red. While connections are blocked all the time it goes on and off.")
        markPicker("Silent mode symbol", \.menuBarItem.silentMark)
            .infoHelp("Show the mode's symbol only in Silent Allow and Silent Deny.", more: "Adds a symbol while the operating mode is Silent Allow or Silent Deny, as a reminder that eNGF decides without asking. Unavailable while Operating mode is on, which shows the symbol of every mode.")
            .disabled(model.settings.menuBarItem.mode)
        markPicker("Filter off warning", \.menuBarItem.filterOffMark)
            .infoHelp("Show a warning triangle while the network filter is off.", more: "Adds a warning triangle to the item while the network filter is off and eNGF blocks nothing, also when it only monitors.")
        Toggle("Alerts waiting", isOn: model.setting(\.menuBarItem.alertBadge))
            .infoHelp("Show how many alerts wait for an answer.", more: "Adds a badge with the number of connection alerts that wait for an answer. It shows nothing while none wait.")
        Toggle("Profile name", isOn: model.setting(\.menuBarItem.profileName))
            .infoHelp("Show the active profile, shortened to 8 characters.", more: "Adds the name of the active profile to the menu bar item, cut to 8 characters.")
    }

    private func markPicker(_ title: String, _ mark: WritableKeyPath<AppSettings, MenuBarItemStyle.Mark>) -> some View {
        Picker(title, selection: model.setting(mark)) {
            ForEach(MenuBarItemStyle.Mark.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
    }
}
