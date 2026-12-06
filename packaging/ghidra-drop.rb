# Modèle Homebrew cask : à placer dans un « tap » (homebrew-ghidra-drop/Casks/ghidra-drop.rb)
cask "ghidra-drop" do
  arch arm: "arm64", intel: "x64"
  version "1.7.0"
  sha256 :no_check
  url "https://github.com/VOTRE-PSEUDO/ghidra-drop/releases/download/v#{version}/ghidra-drop-#{version}-mac-#{arch}.dmg"
  name "Ghidra Drop"
  desc "Décompile et désobfusque des logiciels par glisser-déposer"
  homepage "https://github.com/VOTRE-PSEUDO/ghidra-drop"
  app "Ghidra Drop.app"
end
