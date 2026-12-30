# frozen_string_literal: true

require 'fileutils'
require 'open3'
require 'tmpdir'

# Points the disk cache at a temporary location, so the same cache examples run on every platform.
#
# On POSIX the cache file is a file in the temporary folder, as before. On native Windows the real
# Windows store runs: the helper makes the temporary folder in the real AppData\Local folder of the
# account, adds AppData\Local in it, reports the temporary folder as the profile folder, and returns
# the entry path below it.
module CacheTestLocation
  ENTRY_NAME = 'ksm_cache.bin'
  # The SID of the high mandatory level. The process of an elevated administrator has this level.
  HIGH_INTEGRITY_SID = 'S-1-16-12288'
  # A full path. The job PATH can find the MSYS2 whoami.exe first, and that program does not accept /groups.
  WHOAMI = "#{ENV.fetch('SystemRoot', 'C:\\Windows')}\\System32\\whoami.exe"

  def self.native_windows?
    KeeperSecretsManager::Cache.send(:native_windows?)
  end

  # True when the process runs elevated. Native Windows only: it reads the groups that whoami.exe shows.
  def self.elevated?
    return @elevated unless @elevated.nil?

    output, status = Open3.capture2e(WHOAMI, '/groups', '/fo', 'csv', '/nh')
    raise "whoami.exe failed: #{output}" unless status.success?

    @elevated = output.include?(HIGH_INTEGRITY_SID)
  end

  def self.native_api
    api = KeeperSecretsManager::Cache::WindowsNative.load
    raise 'The native Windows cache backend did not load' unless api

    api
  end

  # Makes a temporary folder for one example. Call it before use_cache_test_location.
  # Without a block it returns the path, and the caller removes the folder.
  def self.mktmpdir(&block)
    return Dir.mktmpdir(&block) unless native_windows?

    # Dir.tmpdir on Windows can be a short 8.3 path, which fails the final path check.
    parent = "#{native_api.profile_directory}\\AppData\\Local"
    return Dir.mktmpdir('ksm-spec-', parent) { |dir| yield windows_path(dir) } if block

    windows_path(Dir.mktmpdir('ksm-spec-', parent))
  end

  def self.windows_path(path)
    path.tr('/', '\\')
  end

  def cache_test_directory
    CacheTestLocation.mktmpdir
  end

  # Stubs the cache location for the current example and returns the cache file path.
  def use_cache_test_location(directory)
    path = if CacheTestLocation.native_windows?
             profile = CacheTestLocation.windows_path(directory)
             FileUtils.mkdir_p("#{profile}\\AppData\\Local")
             allow(CacheTestLocation.native_api).to receive(:profile_directory).and_return(profile)
             "#{profile}\\AppData\\Local\\ksm-ruby-cache\\#{ENTRY_NAME}"
           else
             File.join(directory, ENTRY_NAME)
           end
    allow(KeeperSecretsManager::Cache).to receive(:cache_file_path).and_return(path)
    path
  end
end

RSpec.configure do |config|
  config.before(:each, posix_cache: true) do
    skip 'POSIX cache backend only' if CacheTestLocation.native_windows?
  end

  # With KSM_REQUIRE_WINDOWS_CACHE=1 (the Windows CI job), a Windows example must run, so a skip is a failure.
  config.before(:each, windows_cache: true) do
    required = ENV['KSM_REQUIRE_WINDOWS_CACHE'] == '1'
    if !CacheTestLocation.native_windows?
      raise 'KSM_REQUIRE_WINDOWS_CACHE is set, but this is not native Windows' if required

      skip 'native Windows cache backend only'
    elsif KeeperSecretsManager::Cache::WindowsNative.load.nil?
      raise 'The native Windows cache backend did not load' if required

      skip 'the native Windows cache backend did not load'
    end
  end

  # The run as a standard user sets KSM_WINDOWS_STANDARD_USER=1. That run leaves out the examples that
  # need an elevated administrator.
  config.filter_run_excluding windows_admin: true if ENV['KSM_WINDOWS_STANDARD_USER'] == '1'

  # An example with windows_admin: true needs an elevated administrator on native Windows.
  # With KSM_REQUIRE_WINDOWS_CACHE=1, a process that is not elevated fails the example.
  config.before(:each, windows_admin: true) do
    next if CacheTestLocation.native_windows? && CacheTestLocation.elevated?
    raise 'This example needs an elevated administrator on native Windows' if ENV['KSM_REQUIRE_WINDOWS_CACHE'] == '1'

    skip 'needs an elevated administrator on native Windows'
  end
end
