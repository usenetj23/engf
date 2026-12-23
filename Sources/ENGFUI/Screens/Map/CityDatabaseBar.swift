import ENGFCore
import SwiftUI

struct CityDatabaseBar: View {
    @Environment(AppModel.self) private var model
    let onNotNow: () -> Void

    var body: some View {
        let words = Self.words(for: model.cityDatabaseActivity)
        HStack(spacing: Theme.Spacing.m) {
            Image(systemName: "mappin.and.ellipse").font(.system(size: 16, weight: .medium)).foregroundStyle(Theme.accent).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Spacing.line) {
                Text(words.title).font(.callout.weight(.semibold))
                Text(words.detail).fixedSize(horizontal: false, vertical: true).font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: Theme.Spacing.s)
            CityDatabaseControls(isCompact: true)
            if !model.isDownloadingCityDatabase { Button("Not Now", action: onNotNow).buttonStyle(.borderless).foregroundStyle(.secondary) }
        }
        .padding(.horizontal, Theme.Spacing.m)
        .padding(.vertical, Theme.Spacing.s)
        .accessibilityElement(children: .contain)
    }

    private static func words(for activity: CityDatabaseActivity) -> (title: String, detail: String) {
        switch activity {
        case .idle:
            ("See cities, not just countries",
             "Download the free DB-IP City Lite database (about 60 MB). eNGF contacts \(CityDatabase.host) only for this, and lookups stay on this Mac.")
        case .downloading:
            ("Downloading the city database", "Pins move to cities as soon as it is ready. You can keep using eNGF.")
        case .failed(let reason):
            ("The city database could not be downloaded", reason)
        }
    }
}

struct CityDatabaseControls: View {
    var isCompact = false
    @Environment(AppModel.self) private var model

    var body: some View {
        switch model.cityDatabaseActivity {
        case .idle: installState
        case .downloading(let fraction): progress(fraction)
        case .failed: Button("Try Again", action: download)
        }
    }

    private func download() { model.downloadCityDatabase() }

    private func progress(_ fraction: Double) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            if fraction < 1 {
                ProgressView(value: fraction).frame(width: isCompact ? 90 : 120)
                Text(fraction.formatted(.percent.precision(.fractionLength(0)))).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            } else {
                ProgressView().controlSize(.small)
                Text("Unpacking").foregroundStyle(.secondary).font(.caption)
            }
            Button("Cancel", action: model.cancelCityDatabaseDownload)
        }
    }

    @ViewBuilder private var installState: some View {
        let installed = model.geoDatabase.flatMap { $0.isDownloaded ? $0 : nil }
        switch installed.map({ CityDatabase.isUpdateDue(installedBuild: $0.buildDate, now: Date()) }) {
        case nil: Button("Download", action: download).buttonStyle(.borderedProminent)
        case true?: Button("Update Now", action: download)
        case false?: Text("Up to date").foregroundStyle(.secondary)
        }
    }
}
