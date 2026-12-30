class Spyglass < Formula
  desc "Native passive macOS network recorder and inspector"
  homepage "https://github.com/gitsoufiane/spyglass"
  url "https://github.com/gitsoufiane/spyglass/archive/refs/tags/v0.1.1.tar.gz"
  sha256 "3f9aeb2b3ec7637e4f4b2f15e54d4cb939f9a8fea50cbaece5939b57171718a3"
  license "MIT"
  head "https://github.com/gitsoufiane/spyglass.git", branch: "main"

  depends_on macos: :sonoma
  depends_on xcode: ["15.0", :build]

  def install
    system "swift", "build", *std_swift_args
    bin_dir = Utils.safe_popen_read("swift", "build", *std_swift_args, "--show-bin-path").strip

    app = prefix/"Spyglass.app"
    (app/"Contents/MacOS").mkpath
    (app/"Contents/Resources").mkpath

    cp "#{bin_dir}/SpyglassApp", app/"Contents/MacOS/SpyglassApp"
    cp "#{bin_dir}/spyglass", app/"Contents/MacOS/spyglass"
    chmod 0755, [app/"Contents/MacOS/SpyglassApp", app/"Contents/MacOS/spyglass"]
    cp "Resources/AppIcon.icns", app/"Contents/Resources/AppIcon.icns" if File.exist?("Resources/AppIcon.icns")

    (app/"Contents/Info.plist").write <<~PLIST
      <?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
      <plist version="1.0">
      <dict>
          <key>CFBundleDevelopmentRegion</key>
          <string>en</string>
          <key>CFBundleExecutable</key>
          <string>SpyglassApp</string>
          <key>CFBundleIconFile</key>
          <string>AppIcon</string>
          <key>CFBundleIdentifier</key>
          <string>local.spyglass.inspector</string>
          <key>CFBundleInfoDictionaryVersion</key>
          <string>6.0</string>
          <key>CFBundleName</key>
          <string>Spyglass</string>
          <key>CFBundlePackageType</key>
          <string>APPL</string>
          <key>CFBundleShortVersionString</key>
          <string>#{version}</string>
          <key>CFBundleVersion</key>
          <string>1</string>
          <key>LSMinimumSystemVersion</key>
          <string>14.0</string>
          <key>NSHighResolutionCapable</key>
          <true/>
      </dict>
      </plist>
    PLIST

    system "codesign", "--force", "--deep", "--sign", "-", app
    bin.install_symlink app/"Contents/MacOS/spyglass"
  end

  def caveats
    <<~EOS
      Quick start:
        sudo spyglass record          # passive capture of all apps & system traffic
        spyglass ui                   # open the native Spyglass.app inspector
        spyglass skill install        # install the Pi coding-agent skill
        spyglass audit --json         # automated security & telemetry audit

      Optional: link Spyglass.app into /Applications for Spotlight:
        ln -sf #{opt_prefix}/Spyglass.app /Applications/Spyglass.app

      Logs live at ~/.spyglass/ (summary.json, events.jsonl, spyglass.sqlite).
    EOS
  end

  test do
    assert_match "Spyglass Environment Check", shell_output("#{bin}/spyglass doctor")
    assert_match "name: spyglass", shell_output("#{bin}/spyglass skill print")
  end
end
