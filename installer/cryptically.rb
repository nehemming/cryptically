# The release workflow of nehemming/cryptically makes this file. Do not edit it in the tap.
cask "cryptically" do
  arch arm: "arm64", intel: "amd64"

  version "@VERSION@"
  sha256 arm:   "@ARM64@",
         intel: "@AMD64@"

  url "https://github.com/nehemming/cryptically/releases/download/v#{version}/cryptically-darwin-#{arch}"
  name "cryptically"
  desc "Encrypts files with post-quantum cryptography"
  homepage "https://github.com/nehemming/cryptically"

  depends_on macos: :ventura

  binary "cryptically-darwin-#{arch}", target: "cryptically"

  zap :not_required
end
