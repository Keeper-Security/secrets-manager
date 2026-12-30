# frozen_string_literal: true

require 'spec_helper'
require 'fileutils'
require 'json'
require 'open3'
require 'rbconfig'
require 'securerandom'

# These examples call the real Windows API, so they run only on native Windows. The store examples use a
# temporary profile folder below the real AppData\Local folder of the account, not the real cache folder.
# An example with windows_admin: true needs an elevated administrator, for example to create a symbolic link.
RSpec.describe 'Windows cache store on native Windows', windows_cache: true do
  include CacheTestLocation

  let(:cache) { KeeperSecretsManager::Cache }
  let(:native) { KeeperSecretsManager::Cache::WindowsNative }
  let(:store_class) { KeeperSecretsManager::Cache::WindowsStore }
  let(:native_error) { KeeperSecretsManager::Cache::WindowsStore::NativeError }
  let(:security) { KeeperSecretsManager::Cache::WindowsSecurity }
  let(:api) { CacheTestLocation.native_api }
  let(:sid) { api.process_user_sid }

  def run!(*command)
    output, status = Open3.capture2e(*command)
    raise "#{command.join(' ')} failed: #{output}" unless status.success?

    output
  end

  # The SDDL that Windows PowerShell reads. This check does not use the SDK code.
  # The child process gets no PSModulePath. Windows PowerShell then uses its own module folders, not the
  # PowerShell 7 folders. PowerShell also ends a single-quoted string at a typographic single quote, so
  # the path doubles each single quote character.
  def sddl(path)
    literal = path.gsub(/['\u2018\u2019\u201A\u201B]/) { |quote| quote * 2 }
    run!({ 'PSModulePath' => nil }, 'powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
         "(Get-Acl -LiteralPath '#{literal}').Sddl").strip
  end

  # Windows PowerShell sorts the entries, so the SY entry can come first. It shows the built-in
  # Administrator account (RID 500) as LA.
  def sddl_pattern(flags)
    group = '(?:G:(?:[A-Z]{2}|S-1(?:-\d+)+))?'
    user = Regexp.escape(sid)
    user = "(?:#{user}|LA)" if sid.end_with?('-500')
    user_ace = "\\(A;#{flags};FA;;;#{user}\\)"
    system_ace = "\\(A;#{flags};FA;;;SY\\)"
    /\AO:#{user}#{group}D:P[A-Z]*(?:#{user_ace}#{system_ace}|#{system_ace}#{user_ace})\z/
  end

  # Binds a Windows function for a check that does not use the SDK code.
  def windows_function(library, name, arguments, result)
    Fiddle::Function.new(Fiddle.dlopen(library)[name], arguments, result, need_gvl: true)
  end

  # Opens an existing file with CreateFileW and returns the handle. This check does not use the SDK code.
  def open_handle(path, access, share)
    types = [Fiddle::TYPE_VOIDP, -Fiddle::TYPE_INT, -Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP, -Fiddle::TYPE_INT,
             -Fiddle::TYPE_INT, Fiddle::TYPE_INTPTR_T]
    create = windows_function('kernel32.dll', 'CreateFileW', types, Fiddle::TYPE_INTPTR_T)
    handle = create.call(native.wide(native.long_path(path)), access, share, nil, native::OPEN_EXISTING, 0, 0)
    raise "CreateFileW failed with Windows error #{Fiddle.win32_last_error}" if handle == -1

    handle
  end

  def with_handle(handle)
    yield handle
  ensure
    api.close(handle)
  end

  def folder_security(path)
    with_handle(api.open_directory(path)) { |handle| api.security(handle) }
  end

  def file_security(path)
    with_handle(api.open_file(path, :probe)) { |handle| api.security(handle) }
  end

  def entry_id(path)
    with_handle(api.open_file(path, :probe)) { |handle| api.file_id(handle) }
  end

  def full_control(account, flags)
    security::Ace.new(type: 0, flags: flags, mask: 0x001F_01FF, sid: account)
  end

  # Owner is the account, the DACL is present and protected, and it has only full control for the
  # account and LocalSystem, with no inherited entries.
  def expect_private(info, flags)
    expect(info[:owner]).to eq(sid)
    expect(info[:control] & 0x1004).to eq(0x1004)
    expect(info[:dacl]).to eq([full_control(sid, flags), full_control('S-1-5-18', flags)])
  end

  describe 'native API' do
    it 'loads on 64-bit Ruby' do
      expect(native.load).not_to be_nil
      expect(Fiddle::SIZEOF_VOIDP).to eq(8)
    end

    it 'reads the account SID that whoami shows' do
      expected = run!(CacheTestLocation::WHOAMI, '/user', '/fo', 'csv', '/nh').strip.split(',').last.delete('"')

      expect(sid).to eq(expected)
      expect(store_class::USER_SID_PATTERNS.any? { |pattern| pattern.match?(sid) }).to be true
      puts "Windows cache CI account: #{sid}, elevated: #{CacheTestLocation.elevated?}"
    end

    it 'reads the profile folder of the account' do
      expect(api.profile_directory.casecmp?(ENV.fetch('USERPROFILE'))).to be true
    end

    # Windows finds the profile folder through the account token, so these variables do not change it.
    it 'does not read the profile folder from environment variables' do
      profile = api.profile_directory
      display = store_class.display_path
      names = %w[USERPROFILE LOCALAPPDATA HOME TEMP TMP]
      saved = names.to_h { |name| [name, ENV[name]] }
      CacheTestLocation.mktmpdir do |other|
        names.each { |name| ENV[name] = other }
        expect(api.profile_directory).to eq(profile)
        expect(store_class.display_path).to eq(display)
      ensure
        saved.each { |name, value| ENV[name] = value }
      end
    end

    it 'finds no impersonation' do
      expect(api.impersonating?).to be false
    end

    it 'finds impersonation of the current thread and skips the disk cache' do
      impersonate = windows_function('advapi32.dll', 'ImpersonateSelf', [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      revert = windows_function('advapi32.dll', 'RevertToSelf', [], Fiddle::TYPE_INT)
      begin
        # 2 is SecurityImpersonation.
        expect(impersonate.call(2)).not_to eq(0)
        expect(api.impersonating?).to be true
        expect(store_class.new(api).diagnose).to eq(:impersonation)
      ensure
        revert.call
      end
      expect(api.impersonating?).to be false
    end

    it 'reports C: as a fixed NTFS drive' do
      expect(api.drive_type('C:\\')).to eq(3)
      with_handle(api.open_directory('C:\\')) { |handle| expect(api.file_system_name(handle)).to eq('NTFS') }
    end

    it 'reads the final path of the profile folder' do
      profile = api.profile_directory

      with_handle(api.open_directory(profile)) { |handle| expect(api.final_path(handle).casecmp?(profile)).to be true }
    end

    it 'reports a missing file with its Windows error code' do
      path = "#{api.profile_directory}\\ksm-missing-#{SecureRandom.hex(8)}.bin"

      expect { api.open_file(path, :read) }.to raise_error(native_error) { |error| expect(error.code).to eq(2) }
    end

    it 'reports an existing folder on create' do
      CacheTestLocation.mktmpdir do |dir|
        path = "#{dir}\\new"

        expect(api.create_directory(path, security.directory_sddl(sid))).to be true
        expect(api.create_directory(path, security.directory_sddl(sid))).to be false
      end
    end

    it 'accepts the parent folders of the real cache folder' do
      profile = api.profile_directory
      ['C:\\', 'C:\\Users', profile, "#{profile}\\AppData", "#{profile}\\AppData\\Local"].each do |path|
        puts "#{path}: #{sddl(path)}"
      end

      result = store_class.new(api).diagnose
      expect(%i[ok not_found private_type private_security private_links]).to include(result)
    end
  end

  describe 'store' do
    let(:store) { store_class.default }
    let(:folder) { "#{@profile}\\AppData\\Local\\ksm-ruby-cache" }
    let(:entry) { "#{folder}\\ksm_cache.bin" }

    before do
      @profile = CacheTestLocation.mktmpdir
      use_cache_test_location(@profile)
    end

    after { FileUtils.rm_rf(@profile) if @profile }

    it 'saves, reads, checks and deletes the entry' do
      expect(store.save('data')).to eq(4)
      expect(store.read).to eq('data')
      expect(store.exists?).to be true
      expect(store.delete).to eq(1)
      expect(store.exists?).to be false
      expect(File.exist?(entry)).to be false
      expect(Dir.exist?(folder)).to be true
    end

    it 'works through the Cache methods' do
      expect(cache.save_cache('data')).to eq(4)
      expect(cache.get_cached_data).to eq('data')
      expect(cache.cache_exists?).to be true
      cache.clear_cache
      expect(cache.cache_exists?).to be false
    end

    it 'creates the cache folder with the account as owner and a protected DACL' do
      store.save('data')

      expect_private(folder_security(folder), 0x03)
      expect(sddl(folder)).to match(sddl_pattern('OICI'))
    end

    it 'creates the entry with the account as owner and a protected DACL' do
      store.save('data')

      expect_private(file_security(entry), 0)
      expect(sddl(entry)).to match(sddl_pattern(''))
    end

    it 'makes the temporary file private before it writes data' do
      created = []
      allow(api).to receive(:create_file).and_wrap_original do |original, path, sddl|
        handle = original.call(path, sddl)
        created << [path, api.security(handle), api.final_path(handle)]
        handle
      end
      allow(api).to receive(:write).and_wrap_original do |original, *arguments|
        expect(created.size).to eq(1)
        original.call(*arguments)
      end

      expect(store.save('data')).to eq(4)
      path, info, final = created.first
      expect(path).to match(/\A#{Regexp.escape(folder)}\\ksm-cache-\h{32}\.tmp\z/)
      expect(final.casecmp?(path)).to be true
      expect_private(info, 0)
      expect(Dir.children(folder)).to eq(['ksm_cache.bin'])
    end

    it 'keeps the owner and the DACL when it replaces the entry' do
      store.save('old data')
      before = entry_id(entry)

      expect(store.save('new data')).to eq(8)
      after = entry_id(entry)
      expect(after[:index]).not_to eq(before[:index])
      expect(after[:links]).to eq(1)
      expect_private(file_security(entry), 0)
      expect(sddl(entry)).to match(sddl_pattern(''))
      expect(store.read).to eq('new data')
    end

    it 'replaces the entry while a reader that shares delete access has it open' do
      store.save('old data')
      reader = api.open_file(entry, :read)
      begin
        expect(store.save('new data')).to eq(8)
        expect(api.read(reader, api.size(reader))).to eq('old data')
      ensure
        api.close(reader)
      end

      expect(store.read).to eq('new data')
      expect(Dir.children(folder)).to eq(['ksm_cache.bin'])
    end

    # The example expects Windows to refuse the POSIX rename while another handle has the entry open and
    # does not share delete access. It prints the result before it checks it.
    it 'keeps the old entry when a handle without delete sharing stops the replacement' do
      store.save('old data')
      codes = []
      allow(api).to receive(:replace).and_wrap_original do |original, *arguments|
        original.call(*arguments)
      rescue native_error => e
        codes << e.code
        raise
      end
      handle = open_handle(entry, native::GENERIC_READ, native::FILE_SHARE_READ | native::FILE_SHARE_WRITE)
      saved = begin
        store.save('new data')
      ensure
        api.close(handle)
      end

      puts "Replace while a handle without delete sharing is open: save gave #{saved.inspect}, errors #{codes}"
      expect(saved).to be_nil
      expect(store.read).to eq('old data')
      expect(Dir.children(folder)).to eq(['ksm_cache.bin'])
    end

    %i[write flush replace].each do |step|
      it "keeps the old entry and removes the temporary file when #{step} fails" do
        store.save('old data')
        allow(api).to receive(step).and_raise(native_error.new('Test', 112))

        expect(store.save('new data')).to be_nil
        expect(store.read).to eq('old data')
        expect(Dir.children(folder)).to eq(['ksm_cache.bin'])
      end
    end

    it 'uses the legacy rename and delete when Windows rejects the POSIX flags' do
      posix = [native::FILE_DISPOSITION_INFO_EX, native::FILE_RENAME_INFO_EX]
      allow(api).to receive(:set_information).and_wrap_original do |original, handle, information_class, data|
        next original.call(handle, information_class, data) unless posix.include?(information_class)

        Fiddle.win32_last_error = native::ERROR_INVALID_PARAMETER
        false
      end

      expect(store.save('old data')).to eq(8)
      expect(store.save('new data')).to eq(8)
      expect(store.read).to eq('new data')
      expect(Dir.children(folder)).to eq(['ksm_cache.bin'])
      expect(store.delete).to eq(1)
      expect(File.exist?(entry)).to be false
      expect(api).to have_received(:set_information).with(anything, native::FILE_RENAME_INFO, anything).twice
      expect(api).to have_received(:set_information).with(anything, native::FILE_DISPOSITION_INFO, anything).once
    end

    it 'uses the POSIX rename and delete on this file system' do
      classes = []
      allow(api).to receive(:set_information).and_wrap_original do |original, handle, information_class, data|
        classes << information_class
        original.call(handle, information_class, data)
      end

      expect(store.save('old data')).to eq(8)
      expect(store.save('new data')).to eq(8)
      expect(store.delete).to eq(1)
      rename = native::FILE_RENAME_INFO_EX
      expect(classes).to eq([rename, rename, native::FILE_DISPOSITION_INFO_EX])
    end

    it 'replaces and deletes an entry that has the read-only attribute' do
      expect(store.save('old data')).to eq(8)
      File.chmod(0o444, entry)
      expect(store.save('new data')).to eq(8)
      expect(store.read).to eq('new data')
      File.chmod(0o444, entry)
      expect(store.delete).to eq(1)
      expect(File.exist?(entry)).to be false
    end

    it 'keeps entries complete with concurrent writers and readers' do
      worker = File.join(@profile, 'worker.rb')
      File.write(worker, <<~'RUBY')
        require 'json'
        require 'keeper_secrets_manager'
        profile, name, count = ARGV[0], ARGV[1], Integer(ARGV[2])
        api = KeeperSecretsManager::Cache::WindowsNative.load or abort('The Windows cache backend did not load')
        api.define_singleton_method(:profile_directory) { profile }
        store = KeeperSecretsManager::Cache::WindowsStore.default
        saved = torn = misses = lost = 0
        count.times do |index|
          body = "#{name}-#{index}-#{'x' * (4096 + ((index * 977) % 65_536))}"
          saved += 1 if store.save("#{body.bytesize}:#{body}")
          data = store.read
          if data.nil?
            misses += 1
            # After a save of this worker, an entry must exist, also when a read misses. One check can miss
            # while another worker replaces the entry, so the worker checks up to 3 times.
            lost += 1 if saved.positive? && 3.times.none? { store.exists? }
          else
            length, rest = data.split(':', 2)
            torn += 1 unless rest && rest.bytesize == Integer(length, exception: false)
          end
        end
        puts JSON.generate(saved: saved, torn: torn, misses: misses, lost: lost)
      RUBY
      # The workers load the SDK from the same lib folder as this process: the source tree or the installed gem.
      feature = $LOADED_FEATURES.find { |path| path.match?(%r{[/\\]keeper_secrets_manager\.rb\z}) }
      raise 'keeper_secrets_manager.rb is not loaded' unless feature

      lib = File.dirname(feature)

      workers = Array.new(4) do |index|
        Open3.popen2e(RbConfig.ruby, '-I', lib, worker, @profile, "w#{index}", '40')
      end
      results = workers.map do |input, output, thread|
        input.close
        text = output.read
        expect(thread.value).to be_success, text
        JSON.parse(text.lines.last)
      end

      puts "Concurrent cache workers: #{results}"
      expect(results.sum { |result| result['torn'] }).to eq(0)
      expect(results.sum { |result| result['lost'] }).to eq(0)
      expect(results).to all(satisfy { |result| result['saved'].positive? })
      expect(Dir.children(folder)).to eq(['ksm_cache.bin'])
      expect(store.read).to match(/\A\d+:w\d-\d+-x+\z/)
    end

    # The store keeps each folder on the path open during an operation, and these handles do not share
    # delete access. When the store calls final_path, no file below the cache folder is open, so only the
    # handle of the store can stop the rename.
    it 'stops a rename of the cache folder while an operation holds it open' do
      store.save('old data')
      moved = "#{folder}.moved"
      outcome = nil
      allow(api).to receive(:final_path).and_wrap_original do |original, handle|
        outcome ||= begin
          File.rename(folder, moved)
          :renamed
        rescue SystemCallError => e
          e
        end
        original.call(handle)
      end

      saved = store.save('new data')
      expect(outcome).to be_a(SystemCallError)
      expect(saved).to eq(8)
      expect(Dir.exist?(moved)).to be false
    ensure
      FileUtils.rm_rf(moved) if moved
    end

    # When the store calls create_directory, AppData\Local is the deepest folder that the store has open.
    it 'stops a rename of a parent folder while an operation holds it open' do
      store.save('old data')
      local = "#{@profile}\\AppData\\Local"
      moved = "#{local}.moved"
      outcome = nil
      allow(api).to receive(:create_directory).and_wrap_original do |original, path, sddl|
        outcome ||= begin
          File.rename(local, moved)
          :renamed
        rescue SystemCallError => e
          e
        end
        original.call(path, sddl)
      end

      saved = store.save('new data')
      expect(outcome).to be_a(SystemCallError)
      expect(saved).to eq(8)
      expect(Dir.exist?(moved)).to be false
    ensure
      FileUtils.rm_rf(moved) if moved
    end

    it 'skips a junction in place of the cache folder' do
      store.save('data')
      real = "#{folder}.real"
      File.rename(folder, real)
      run!('cmd.exe', '/c', 'mklink', '/J', folder, real)
      begin
        expect(store.diagnose).to eq(:private_type)
        expect(store.read).to be_nil
        expect(store.save('new data')).to be_nil
        expect(File.binread("#{real}\\ksm_cache.bin")).to eq('data')
      ensure
        Dir.rmdir(folder)
        File.rename(real, folder)
      end
      expect(store.read).to eq('data')
    end

    it 'skips a junction in place of a parent folder' do
      store.save('data')
      app_data = "#{@profile}\\AppData"
      File.rename(app_data, "#{app_data}.real")
      run!('cmd.exe', '/c', 'mklink', '/J', app_data, "#{app_data}.real")
      begin
        expect(store.diagnose).to eq(:component_type)
        expect(store.read).to be_nil
      ensure
        Dir.rmdir(app_data)
        File.rename("#{app_data}.real", app_data)
      end
      expect(store.read).to eq('data')
    end

    it 'skips a directory symbolic link in place of the cache folder', windows_admin: true do
      store.save('data')
      real = "#{folder}.real"
      File.rename(folder, real)
      run!('cmd.exe', '/c', 'mklink', '/D', folder, real)
      begin
        expect(store.diagnose).to eq(:private_type)
        expect(store.read).to be_nil
        expect(store.save('new data')).to be_nil
        expect(File.binread("#{real}\\ksm_cache.bin")).to eq('data')
      ensure
        Dir.rmdir(folder)
        File.rename(real, folder)
      end
      expect(store.read).to eq('data')
    end

    it 'skips a directory symbolic link in place of a parent folder', windows_admin: true do
      store.save('data')
      app_data = "#{@profile}\\AppData"
      File.rename(app_data, "#{app_data}.real")
      run!('cmd.exe', '/c', 'mklink', '/D', app_data, "#{app_data}.real")
      begin
        expect(store.diagnose).to eq(:component_type)
        expect(store.read).to be_nil
      ensure
        Dir.rmdir(app_data)
        File.rename("#{app_data}.real", app_data)
      end
      expect(store.read).to eq('data')
    end

    it 'skips a symbolic link in place of the entry and does not change its target', windows_admin: true do
      store.save('data')
      # The target is a private file of the account, so a store that follows the link reads and deletes it.
      target = "#{@profile}\\target.bin"
      with_handle(api.create_file(target, security.file_sddl(sid))) { |handle| api.write(handle, 'target data') }
      expect_private(file_security(target), 0)
      File.delete(entry)
      File.symlink(target, entry)

      expect(store.read).to be_nil
      expect(store.exists?).to be false
      expect(store.delete).to be_nil
      expect(store.save('new data')).to eq(8)
      expect(File.lstat(entry).symlink?).to be false
      expect(store.read).to eq('new data')
      expect(File.binread(target)).to eq('target data')
    end

    it 'skips an entry with a second name' do
      store.save('data')
      copy = "#{folder}\\copy.bin"
      File.link(entry, copy)

      expect(entry_id(entry)[:links]).to eq(2)
      expect(store.read).to be_nil
      expect(store.exists?).to be false
      File.delete(copy)
      expect(store.read).to eq('data')
    end

    {
      'an entry for another account' => ['/grant', '*S-1-5-32-545:(R)'],
      'inheritance' => ['/inheritance:e']
    }.each do |name, arguments|
      it "skips an entry with #{name}, and a new save replaces it" do
        store.save('data')
        run!('icacls.exe', entry, *arguments)

        expect(store.read).to be_nil
        expect(store.exists?).to be false
        expect(store.save('new data')).to eq(8)
        expect(store.read).to eq('new data')
        expect_private(file_security(entry), 0)
      end

      it "skips a cache folder with #{name}" do
        store.save('data')
        run!('icacls.exe', folder, *arguments)

        expect(store.diagnose).to eq(:private_security)
        expect(store.read).to be_nil
        expect(store.save('new data')).to be_nil
      end
    end

    # The account keeps full control of the cache folder and the entry, so the after hook can remove them.
    it 'skips the delete in a cache folder with an entry for another account' do
      store.save('data')
      run!('icacls.exe', folder, '/grant', '*S-1-5-32-545:(R)')

      expect(store.diagnose).to eq(:private_security)
      expect(store.delete).to be_nil
      expect(cache.clear_cache).to be_nil
      expect(File.exist?(entry)).to be true
    end

    it 'skips an entry and a cache folder with the Administrators group as owner', windows_admin: true do
      store.save('data')

      run!('icacls.exe', entry, '/setowner', '*S-1-5-32-544')
      expect(store.read).to be_nil
      run!('icacls.exe', folder, '/setowner', '*S-1-5-32-544')
      expect(store.diagnose).to eq(:private_security)
    end

    it 'skips a parent folder that other accounts can change' do
      store.save('data')
      run!('icacls.exe', "#{@profile}\\AppData", '/grant', '*S-1-1-0:(M)')

      expect(store.diagnose).to eq(:component_rights)
      expect(store.read).to be_nil
    end

    it 'accepts read access for other accounts on a parent folder' do
      run!('icacls.exe', "#{@profile}\\AppData", '/grant', '*S-1-1-0:(RX)')

      expect(store.save('data')).to eq(4)
      expect(store.read).to eq('data')
    end

    it 'does not use the disk cache when KSM_CACHE_DIR is set' do
      override = "#{@profile}\\override"
      Dir.mkdir(override)
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(override)

      expect(cache.save_cache('data')).to be_nil
      expect(cache.get_cached_data).to be_nil
      expect(cache.cache_exists?).to be false
      expect(Dir.children(override)).to be_empty
      expect(Dir.exist?(folder)).to be false
    end

    it 'uses the disk cache when KSM_CACHE_DIR is blank' do
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(" \t")

      expect(cache.save_cache('data')).to eq(4)
      expect(cache.get_cached_data).to eq('data')
    end

    it 'keeps online requests working when the backend does not load' do
      native.send(:reset_for_tests)
      allow(native).to receive(:require).with('fiddle').and_raise(LoadError)
      response = KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: 'body')
      allow(KeeperSecretsManager::CachingPostFunction).to receive(:make_http_request).and_return(response)
      key = KeeperSecretsManager::Dto::TransmissionKey.new(public_key_id: 10, key: 'k' * 32, encrypted_key: 'e')
      payload = KeeperSecretsManager::Dto::EncryptedPayload.new(encrypted_payload: 'p', signature: 's')

      begin
        expect(cache.save_cache('data')).to be_nil
        expect(cache.cache_exists?).to be false
        result = KeeperSecretsManager::CachingPostFunction.call(
          'https://keepersecurity.com/api/rest/sm/v1/get_secret', key, payload, true,
          app_key: 'a' * 32, request_json: '{}'
        )
        expect(result).to equal(response)
        expect(Dir.exist?(folder)).to be false
      ensure
        native.send(:reset_for_tests)
      end
    end
  end
end
