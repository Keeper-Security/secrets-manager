# frozen_string_literal: true

# Runs one step of the Windows disk cache scenarios with the installed keeper_secrets_manager gem.
# test/windows/run_cache_scenarios.ps1 runs the steps as different Windows accounts.
#
#   ruby cache_scenarios.rb STEP [ARGUMENT]
#
# These steps need an argument:
#   other-account PROFILE   PROFILE is the profile folder of the account that owns the cache.
#   tamper KIND             KIND is a key of TAMPER. untamper KIND takes a key of UNTAMPER.
#   specs SPEC_DIR          SPEC_DIR is a copy of the spec folder of the SDK.
#
# A step prints "SCENARIO PASS <step> [ARGUMENT]" when all of its checks pass. Otherwise it exits with
# status 1. Run this script without Bundler and without -I, so it loads the installed gem.

if defined?(Bundler)
  warn 'SCENARIO FAIL: run this script without Bundler'
  exit 1
end

require 'base64'
require 'json'
require 'open3'
require 'openssl'
require 'securerandom'
require 'tmpdir'
require 'keeper_secrets_manager'

module CacheScenarios
  STATE_NAME = 'ksm-windows-cache-scenario.json'
  # A full path. The PATH of an account can find another whoami.exe first.
  WHOAMI = "#{ENV.fetch('SystemRoot', 'C:\\Windows')}\\System32\\whoami.exe"
  # Nothing listens on port 1, so each request fails to connect, as in a network outage.
  HOSTNAME = '127.0.0.1:1'
  RECORD_UID = 'WindowsCacheRecord0001'
  SYSTEM_SID = 'S-1-5-18'
  EVERYONE_SID = 'S-1-1-0'
  # The Windows cache spec files, in SPEC_DIR/keeper_secrets_manager/unit.
  SPEC_FILES = %w[
    cache_spec.rb cache_request_matching_spec.rb windows_security_spec.rb
    windows_cache_store_spec.rb windows_native_spec.rb windows_cache_native_spec.rb
  ].freeze

  Cache = KeeperSecretsManager::Cache
  Native = KeeperSecretsManager::Cache::WindowsNative
  Store = KeeperSecretsManager::Cache::WindowsStore
  Post = KeeperSecretsManager::CachingPostFunction

  module_function

  def fail!(message)
    warn "SCENARIO FAIL: #{message}"
    exit 1
  end

  def check(condition, message)
    fail!(message) unless condition
  end

  def run!(*command)
    output, status = Open3.capture2e(*command)
    fail!("#{command.join(' ')} failed: #{output.strip}") unless status.success?
    output
  end

  def windows?
    Gem.win_platform?
  end

  def api
    Native.load || fail!('The Windows cache backend did not load')
  end

  def sid
    api.process_user_sid
  end

  def profile
    api.profile_directory
  end

  def cache_folder(profile_path = profile)
    "#{profile_path}\\AppData\\Local\\ksm-ruby-cache"
  end

  def cache_entry(profile_path = profile)
    "#{cache_folder(profile_path)}\\ksm_cache.bin"
  end

  def new_state
    {
      'nonce' => SecureRandom.hex(8),
      'config' => {
        'hostname' => HOSTNAME,
        'clientId' => Base64.strict_encode64(SecureRandom.random_bytes(48)),
        'privateKey' => Base64.strict_encode64(OpenSSL::PKey::EC.generate('prime256v1').to_der),
        'serverPublicKeyId' => '10',
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      }
    }
  end

  # The state file is in the temporary folder of the account, so each account has its own.
  def state_file
    File.join(Dir.tmpdir, STATE_NAME)
  end

  def load_state
    puts "State file: #{state_file}"
    JSON.parse(File.read(state_file))
  rescue SystemCallError, JSON::ParserError => e
    fail!("Cannot read the scenario state #{state_file} (#{e.class}). Run the fill step first.")
  end

  def title(state)
    "Windows cache record #{state.fetch('nonce')}"
  end

  def secrets_manager(state)
    storage = KeeperSecretsManager::Storage::InMemoryStorage.new(state.fetch('config'))
    KeeperSecretsManager.new(config: storage, custom_post_function: Post)
  end

  # A get_secret reply with one record, encrypted as the server encrypts it.
  def mock_response(url, transmission_key, state)
    check(url == "https://#{HOSTNAME}/api/rest/sm/v1/get_secret", "Unexpected request URL #{url}")
    app_key = Base64.strict_decode64(state.fetch('config').fetch('appKey'))
    record_key = SecureRandom.random_bytes(32)
    data = { 'type' => 'login', 'title' => title(state), 'fields' => [{ 'type' => 'login', 'value' => ['user'] }] }
    record = {
      'recordUid' => RECORD_UID,
      'data' => KeeperSecretsManager::Utils.bytes_to_base64(
        KeeperSecretsManager::Crypto.encrypt_aes_gcm(data.to_json, record_key)
      ),
      'recordKey' => KeeperSecretsManager::Utils.bytes_to_base64(
        KeeperSecretsManager::Crypto.encrypt_aes_gcm(record_key, app_key)
      ),
      'revision' => 1
    }
    body = JSON.generate('records' => [record], 'warnings' => [])
    KeeperSecretsManager::Dto::KSMHttpResponse.new(
      status_code: 200, data: KeeperSecretsManager::Crypto.encrypt_aes_gcm(body, transmission_key.key)
    )
  end

  # Replaces the HTTP request of CachingPostFunction with a successful reply for the block.
  def with_online_server(state)
    original = Post.method(:make_http_request)
    Post.define_singleton_method(:make_http_request) do |url, transmission_key, _payload, _verify|
      CacheScenarios.mock_response(url, transmission_key, state)
    end
    yield
  ensure
    Post.define_singleton_method(:make_http_request, original)
  end

  # Runs the block with the real HTTP request, and checks that the request failed to connect.
  def with_outage
    original = Post.method(:make_http_request)
    seen = []
    Post.define_singleton_method(:make_http_request) do |*arguments|
      original.call(*arguments)
    rescue KeeperSecretsManager::NetworkError => e
      seen << e.cause.class
      raise
    end
    begin
      yield
    ensure
      Post.define_singleton_method(:make_http_request, original)
      connect_error = seen.size == 1 && seen.first.is_a?(Class) && seen.first <= SystemCallError
      check(connect_error, "The request did not fail to connect: #{seen.inspect}")
    end
  end

  def check_location
    return unless windows?

    expected = "#{ENV.fetch('USERPROFILE')}\\AppData\\Local\\ksm-ruby-cache\\ksm_cache.bin"
    check(Cache.cache_file_path.casecmp?(expected), "Cache path #{Cache.cache_file_path} is not #{expected}")
    check(Store.default.diagnose == :ok, "The store does not accept the cache folder: #{Store.default.diagnose}")
  end

  # The installed gem loaded, not the workspace copy, and the Windows backend is in it.
  def step_check_install(_argument)
    spec = Gem.loaded_specs['keeper_secrets_manager']
    check(spec, 'keeper_secrets_manager did not load as an installed gem')
    root = File.expand_path(spec.full_gem_path).downcase
    in_gem_path = Gem.path.any? { |dir| root.start_with?("#{File.expand_path(dir).downcase}/") }
    check(in_gem_path, "The gem is not in a gem folder: #{root}")
    features = $LOADED_FEATURES.grep(%r{/keeper_secrets_manager(?:/|\.rb\z)}i)
    check(features.all? { |path| File.expand_path(path).downcase.start_with?("#{root}/") },
          'A keeper_secrets_manager file loaded from outside the installed gem')
    check($LOAD_PATH.none? { |path| path.tr('\\', '/').downcase.include?('/sdk/ruby/lib') },
          'A workspace folder is in the load path')
    check(File.file?(File.join(root, 'lib', 'keeper_secrets_manager', 'cache', 'windows_native.rb')),
          'The Windows cache backend is not in the installed gem')
    api if windows?
    puts "Installed gem: #{spec.full_gem_path} #{spec.version}; Ruby #{RUBY_VERSION} #{RUBY_PLATFORM}"
    puts "Fiddle #{Fiddle::VERSION}" if defined?(Fiddle)
  end

  # Online request: the SDK saves the reply in the disk cache.
  def step_fill(_argument)
    state = new_state
    File.write(state_file, JSON.generate(state))
    puts "State file: #{state_file}"
    titles = with_online_server(state) { secrets_manager(state).get_secrets.map(&:title) }
    check(titles == [title(state)], "Unexpected records: #{titles.inspect}")
    check(Cache.cache_exists?, 'No cache entry after a successful request')
    check_location
  end

  # A new process with no network: the SDK returns the records from the disk cache.
  def step_outage(_argument)
    state = load_state
    titles = with_outage { secrets_manager(state).get_secrets.map(&:title) }
    check(titles == [title(state)], "Unexpected records from the cache: #{titles.inspect}")
    check_location
  end

  # No network and no usable cache entry: the SDK raises the original network error.
  def step_expect_miss(_argument)
    state = load_state
    titles = with_outage { secrets_manager(state).get_secrets.map(&:title) }
    fail!("The SDK used a cache entry that it must not use: #{titles.inspect}")
  rescue KeeperSecretsManager::NetworkError => e
    check(e.status_code.nil?, "Unexpected status code #{e.status_code}")
  end

  def security_of(path, directory:)
    handle = directory ? api.open_directory(path) : api.open_file(path, :probe)
    api.security(handle)
  ensure
    api.close(handle) if handle
  end

  # The SDDL text of Windows PowerShell for a path. Windows PowerShell gets the PSModulePath value of
  # PowerShell 7 through an intermediate process, and then Get-Acl does not load. Without the variable,
  # Windows PowerShell uses its default module path. PowerShell also ends a single-quoted string at a
  # typographic single quote, so the path doubles each single quote character.
  def powershell_sddl(path)
    env = ENV.keys.select { |name| name.casecmp?('PSModulePath') }.to_h { |name| [name, nil] }
    literal = path.gsub(/['\u2018\u2019\u201A\u201B]/) { |quote| quote * 2 }
    command = "(Get-Acl -LiteralPath '#{literal}').Sddl"
    run!(env, 'powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command).strip
  end

  # The owner is the account, and the protected DACL has full control for the account and LocalSystem
  # only. The SDDL text shows the built-in Administrator (RID 500) as LA, and Get-Acl can sort the ACEs.
  def sddl_pattern(account, ace_flags)
    user = Regexp.escape(account)
    user = "(?:#{user}|LA)" if account.end_with?('-500')
    user_ace = "\\(A;#{ace_flags};FA;;;#{user}\\)"
    system_ace = "\\(A;#{ace_flags};FA;;;SY\\)"
    /\AO:#{user}(?:G:(?:[A-Z]{2}|S-1(?:-\d+)+))?D:P[A-Z]*(?:#{user_ace}#{system_ace}|#{system_ace}#{user_ace})\z/
  end

  # The cache folder and the entry have the account as owner and a protected DACL for the account and
  # LocalSystem only. The step checks the native view and the view of Windows PowerShell.
  def step_inspect(_argument)
    account = sid
    { cache_folder => 0x03, cache_entry => 0x00 }.each do |path, flags|
      info = security_of(path, directory: !flags.zero?)
      check(info[:owner] == account, "#{path} owner is #{info[:owner]}, not #{account}")
      check((info[:control] & 0x1004) == 0x1004, "#{path} DACL is not protected")
      aces = info[:dacl].map { |ace| [ace.type, ace.flags, ace.mask, ace.sid] }
      expected = [[0, flags, 0x001F_01FF, account], [0, flags, 0x001F_01FF, SYSTEM_SID]]
      check(aces == expected, "#{path} DACL is #{aces.inspect}")

      sddl = powershell_sddl(path)
      puts "#{path}: #{sddl}"
      check(sddl_pattern(account, flags.zero? ? '' : 'OICI').match?(sddl), "#{path} SDDL is wrong: #{sddl}")
    end
  end

  def expect_denied(action)
    yield
    fail!("Another account could #{action}")
  rescue Errno::EACCES, Errno::EPERM
    puts "Denied as expected: #{action}"
  end

  # icacls must fail with access denied: exit status 5 or the text. Another failure, for example a wrong
  # path or a wrong argument, proves nothing.
  def expect_icacls_denied(action, *arguments)
    output, status = Open3.capture2e('icacls.exe', *arguments)
    fail!("Another account could #{action}") if status.success?
    denied = status.exitstatus == 5 || output.include?('Access is denied')
    check(denied, "icacls failed for another reason when it tried to #{action}: #{output.scrub.strip}")
    puts "Denied as expected: #{action}"
  end

  # The harness gives this account access to the AppData\Local folder of the first account. So this
  # account can list that folder, and only the DACLs that the SDK sets can stop the actions below.
  def check_owner_local_folder(owner_profile)
    local = "#{owner_profile}\\AppData\\Local"
    names = Dir.children(local)
    check(names.any? { |name| name.casecmp?('ksm-ruby-cache') }, "#{local} has no ksm-ruby-cache folder")
    puts "This account can list #{local}"
  rescue SystemCallError => e
    fail!("This account cannot list #{local} (#{e.class}). The harness must give it access first.")
  end

  # This account tries to move a file of its own onto the entry. The file is in a new folder in the temporary
  # folder of this account. On the CI runner, that folder is on the volume of the entry, so File.rename tries
  # a rename, not a copy. Dir.mktmpdir removes the folder and the file, also after a failure.
  def expect_replace_denied(entry)
    Dir.mktmpdir('ksm-replace-') do |directory|
      source = File.join(directory, 'replacement.bin')
      File.binwrite(source, 'x')
      expect_denied("replace the entry with #{source}") { File.rename(source, entry) }
    end
  end

  # Runs as a second standard account. ARGUMENT is the profile folder of the first account.
  def step_other_account(owner_profile)
    folder = cache_folder(owner_profile)
    entry = cache_entry(owner_profile)
    check_owner_local_folder(owner_profile)
    expect_denied('read the entry') { File.binread(entry) }
    expect_denied('open the entry for write') { File.open(entry, 'r+b') { nil } }
    # 'r+b' also needs read access. This open needs only write access. It does not create, truncate or write
    # the entry. File::BINARY makes Ruby call CreateFileW itself, as for 'r+b'.
    expect_denied('open the entry for write only') { File.open(entry, File::WRONLY | File::BINARY) { nil } }
    expect_denied('delete the entry') { File.delete(entry) }
    expect_denied('rename the entry') { File.rename(entry, "#{folder}\\moved.bin") }
    expect_replace_denied(entry)
    expect_denied('add a file to the cache folder') { File.binwrite("#{folder}\\planted.bin", 'x') }
    expect_denied('list the cache folder') { Dir.children(folder) }
    expect_denied('rename the cache folder') { File.rename(folder, "#{folder}.moved") }
    # Gem.default_dir: for a standard user, RubyInstaller sets GEM_HOME to a user folder, so Gem.dir changes.
    gem_probe = File.join(Gem.default_dir, "ksm-probe-#{Process.pid}.txt")
    expect_denied('write to the gem folder') { File.binwrite(gem_probe, 'x') }
    [entry, folder].each do |path|
      expect_icacls_denied("change the DACL of #{path}", path, '/grant', "*#{sid}:(F)")
      expect_icacls_denied("change the owner of #{path}", path, '/setowner', "*#{sid}")
    end
  end

  TAMPER = {
    'entry-ace' => -> { run!('icacls.exe', cache_entry, '/grant', "*#{EVERYONE_SID}:(R)") },
    'entry-inheritance' => -> { run!('icacls.exe', cache_entry, '/inheritance:e') },
    'folder-ace' => -> { run!('icacls.exe', cache_folder, '/grant', "*#{EVERYONE_SID}:(R)") },
    'folder-junction' => lambda {
      File.rename(cache_folder, "#{cache_folder}.real")
      run!('cmd.exe', '/c', 'mklink', '/J', cache_folder, "#{cache_folder}.real")
    },
    'hard-link' => -> { File.link(cache_entry, "#{cache_folder}\\copy.bin") }
  }.freeze

  UNTAMPER = {
    'folder-ace' => -> { run!('icacls.exe', cache_folder, '/remove:g', "*#{EVERYONE_SID}") },
    'folder-junction' => lambda {
      Dir.rmdir(cache_folder)
      File.rename("#{cache_folder}.real", cache_folder)
    },
    'hard-link' => -> { File.delete("#{cache_folder}\\copy.bin") }
  }.freeze

  # Changes the cache folder or the entry so that the store must not use it.
  def step_tamper(kind)
    TAMPER.fetch(kind) { fail!("Unknown tamper kind #{kind}") }.call
    check(!Cache.cache_exists?, "The store accepts the entry after #{kind}")
  end

  # Undoes a change that a new save cannot repair.
  def step_untamper(kind)
    UNTAMPER.fetch(kind) { fail!("Unknown tamper kind #{kind}") }.call
    check(Cache.cache_exists?, "The store does not accept the entry after the undo of #{kind}")
  end

  def cache_snapshot
    [File.binread(cache_entry), Dir.children(cache_folder).sort]
  end

  # Runs while a folder check fails: an online request still works, and the SDK does not change the
  # cache folder or the entry.
  def step_online_skip(_argument)
    reason = Store.default.diagnose
    check(reason != :ok, 'The store accepts the cache folder')
    puts "Store result: #{reason}"
    before = cache_snapshot
    state = load_state
    titles = with_online_server(state) { secrets_manager(state).get_secrets.map(&:title) }
    check(titles == [title(state)], 'The online request failed while the folder check fails')
    check(cache_snapshot == before, 'The SDK changed the cache folder or the entry')
  end

  # A nonblank KSM_CACHE_DIR turns off the disk cache on native Windows. A blank value is not an override.
  def step_override(_argument)
    before = File.binread(cache_entry)
    Dir.mktmpdir('ksm-override-') do |directory|
      ENV['KSM_CACHE_DIR'] = directory
      check(Store.default.diagnose == :override, "KSM_CACHE_DIR does not turn off the store: #{Store.default.diagnose}")
      state = new_state
      titles = with_online_server(state) { secrets_manager(state).get_secrets.map(&:title) }
      check(titles == [title(state)], 'The online request failed with KSM_CACHE_DIR')
      check(!Cache.cache_exists?, 'Cache.cache_exists? is true with KSM_CACHE_DIR')
      check(Dir.children(directory).empty?, 'The SDK wrote to KSM_CACHE_DIR')
    end
    check(File.binread(cache_entry) == before, 'The SDK changed the cache entry with KSM_CACHE_DIR')
    ENV['KSM_CACHE_DIR'] = " \t"
    check(Store.default.diagnose == :ok, 'A blank KSM_CACHE_DIR turns off the store')
  ensure
    ENV.delete('KSM_CACHE_DIR')
  end

  # LocalSystem, LocalService and NetworkService: no disk cache, and online requests still work.
  def step_skip_identity(_argument)
    puts "Account #{sid}"
    check(Store.default.diagnose == :unsupported_identity, "Unexpected store result: #{Store.default.diagnose}")
    state = new_state
    titles = with_online_server(state) { secrets_manager(state).get_secrets.map(&:title) }
    check(titles == [title(state)], 'The online request failed for a service account')
    check(Cache.save_cache('data').nil?, 'The store saved data for a service account')
    check(!Cache.cache_exists?, 'Cache.cache_exists? is true for a service account')
  end

  # A standard user has a medium integrity token. An elevated administrator has a high integrity token.
  def check_not_elevated
    groups = run!(WHOAMI, '/groups', '/fo', 'csv', '/nh')
    check(groups.include?('S-1-16-8192'), 'The process does not have a medium integrity token')
    check(!groups.include?('S-1-16-12288'), 'The process is elevated')
  end

  def spec_arguments(spec_dir, json)
    files = SPEC_FILES.map { |name| File.join(spec_dir, 'keeper_secrets_manager', 'unit', name) }
    files.each { |file| check(File.file?(file), "The spec file #{file} is missing") }
    ['-I', spec_dir, '--require', 'spec_helper', '--tag', '~posix_cache',
     '--format', 'documentation', '--format', 'json', '--out', json, *files]
  end

  # Runs RSpec in this process. The current folder changes to a new temporary folder, so RSpec can write
  # its status file there. Returns the path of the JSON report.
  def run_specs(spec_dir)
    require 'rspec/core'
    $stdout.sync = true
    Dir.chdir(Dir.mktmpdir('ksm-specs-'))
    json = File.join(Dir.pwd, 'rspec.json')
    status = RSpec::Core::Runner.run(spec_arguments(spec_dir, json), $stderr, $stdout)
    check(status.zero?, "RSpec exited with status #{status}")
    json
  end

  # Each spec file ran at least one example.
  def check_spec_files(examples)
    counts = examples.map { |example| File.basename(example.fetch('id').sub(/\[[\d:]+\]\z/, '')) }.tally
    puts "Examples for each spec file: #{counts}"
    missing = SPEC_FILES - counts.keys
    check(missing.empty?, "No examples ran from #{missing.join(', ')}")
  end

  # The run has examples, and no failure, no pending example and no error outside an example.
  def check_spec_summary(summary)
    puts "RSpec summary: #{JSON.generate(summary)}"
    check(summary.fetch('example_count').positive?, 'RSpec ran no examples')
    %w[failure_count pending_count errors_outside_of_examples_count].each do |key|
      check(summary.fetch(key).zero?, "The RSpec #{key} is #{summary.fetch(key)}")
    end
  end

  def check_spec_report(json)
    report = JSON.parse(File.read(json))
    check_spec_summary(report.fetch('summary'))
    check_spec_files(report.fetch('examples'))
  rescue SystemCallError, JSON::ParserError, KeyError => e
    fail!("Cannot read the RSpec report #{json} (#{e.class}: #{e.message})")
  end

  # Runs the Windows cache spec files in this process with the installed gem, as a standard user.
  # Examples that need an elevated administrator do not run.
  def step_specs(spec_dir)
    folder = File.expand_path(spec_dir.to_s)
    check(File.file?(File.join(folder, 'spec_helper.rb')), "#{folder} is not a spec folder")
    ENV['KSM_REQUIRE_WINDOWS_CACHE'] = '1'
    ENV['KSM_WINDOWS_STANDARD_USER'] = '1'
    check_not_elevated
    step_check_install(nil)
    check_spec_report(run_specs(folder))
    step_check_install(nil)
  end

  STEPS = %w[
    check-install fill outage expect-miss inspect other-account tamper untamper online-skip override
    skip-identity specs
  ].freeze

  def main(arguments)
    step, argument = arguments
    unless STEPS.include?(step)
      fail!("Usage: ruby #{File.basename(__FILE__)} STEP [ARGUMENT]; steps: #{STEPS.join(', ')}")
    end
    windows_only = %w[inspect other-account tamper untamper online-skip override skip-identity specs]
    fail!("The #{step} step needs native Windows") if windows_only.include?(step) && !windows?

    send("step_#{step.tr('-', '_')}", argument)
    puts "SCENARIO PASS #{[step, argument].compact.join(' ')}"
  end
end

CacheScenarios.main(ARGV) if $PROGRAM_NAME == __FILE__
