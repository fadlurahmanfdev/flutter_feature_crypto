#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint crypto_vault.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'crypto_vault'
  s.version          = '0.1.0.'
  s.summary          = 'Cryptography library with software and hardware-backed keys.'
  s.description      = <<-DESC
Cryptography library with software and hardware-backed keys.
                       DESC
  s.homepage         = 'https://github.com/fadlurahmanfdev/crypto_vault'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'fadlurahmanfdev' => 'https://github.com/fadlurahmanfdev' }
  s.source           = { :path => '.' }
  s.source_files = 'crypto_vault/Sources/crypto_vault/**/*'
  s.dependency 'Flutter'
  s.platform = :ios, '13.0'

  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version = '5.0'
end
