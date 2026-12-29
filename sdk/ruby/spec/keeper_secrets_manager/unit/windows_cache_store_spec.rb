# frozen_string_literal: true

require 'spec_helper'

RSpec.describe KeeperSecretsManager::Cache::WindowsStore do
  let(:fake) { FakeWindowsApi.new }
  let(:store) { described_class.new(fake) }
  let(:security) { KeeperSecretsManager::Cache::WindowsSecurity }
  let(:user_sid) { FakeWindowsApi::USER_SID }
  let(:other_sid) { FakeWindowsApi::OTHER_USER_SID }
  let(:profile) { fake.profile }
  let(:app_data) { "#{profile}\\AppData" }
  let(:local) { fake.local_app_data_path }
  let(:directory) { fake.entry_directory }
  let(:entry) { fake.entry_path }
  let(:components) { ['C:\\', 'C:\\Users', profile, app_data, local] }
  let(:private_folder_sddl) { "O:#{user_sid}D:P(A;OICI;FA;;;#{user_sid})(A;OICI;FA;;;SY)" }
  let(:private_file_sddl) { "O:#{user_sid}D:P(A;;FA;;;#{user_sid})(A;;FA;;;SY)" }
  let(:inherited_sddl) { FakeWindowsApi.default_sddl(user_sid)[:inherited] }
  let(:stop) { Class.new(StandardError) }

  before do
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
    allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return(nil)
  end

  after do
    expect(fake.open_handle_count).to eq(0), "open handles: #{fake.open_handles.map { |h| h.node.path }}"
  end

  def debug_on
    allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')
  end

  def save_old_entry
    expect(store.save('old data')).to eq(8)
  end

  def temp_files
    fake.children(directory).grep(/\Aksm-cache-/)
  end

  def handle_paths(method)
    fake.calls_to(method).map { |call| call[1] }
  end

  # Raises error in this thread from another thread, as Thread#raise and Timeout do.
  def raise_from_another_thread(error)
    target = Thread.current
    Thread.new { target.raise(error) }.join
  end

  # Raises stop from another thread once, right after the first call of method returns.
  def raise_once_after(method)
    armed = true
    fake.after_call(method) do
      next unless armed

      armed = false
      raise_from_another_thread(stop)
    end
  end

  def expect_silent_skip(reason)
    debug_on
    expect(store.diagnose(create: true)).to eq(reason)
    expect do
      expect(store.save('data')).to be_nil
      expect(store.read).to be_nil
      expect(store.exists?).to be false
      expect(store.delete).to be_nil
    end.not_to output.to_stderr
    expect(fake.calls_to(:create_file)).to be_empty
  end

  describe 'save and read' do
    it 'reads the data that it saved' do
      expect(store.save('cached data')).to eq(11)
      expect(store.read).to eq('cached data')
      expect(store.exists?).to be true
    end

    it 'keeps binary data unchanged' do
      data = "\x00\x01\x02\xFF\xFE\r\n\x1A".b
      store.save(data)

      result = store.read
      expect(result).to eq(data)
      expect(result.encoding).to eq(Encoding::BINARY)
    end

    it 'saves and reads empty data' do
      expect(store.save('')).to eq(0)
      expect(store.read).to eq('')
      expect(store.exists?).to be true
    end

    it 'saves and reads 10 MB' do
      data = 'x' * (10 * 1024 * 1024)

      expect(store.save(data)).to eq(10 * 1024 * 1024)
      expect(store.read).to eq(data)
    end

    it 'returns the byte size of text data' do
      expect(store.save("caf\u00e9")).to eq(5)
      expect(store.read).to eq("caf\u00e9".b)
    end

    it 'replaces the previous entry' do
      save_old_entry
      store.save('new data')

      expect(store.read).to eq('new data')
      expect(fake.children(directory)).to eq(['ksm_cache.bin'])
    end

    it 'creates the cache folder with a private descriptor' do
      store.save('data')

      expect(fake.calls_to(:create_directory)).to eq([[:create_directory, directory, private_folder_sddl]])
      expect(fake.node(directory).security).to eq(FakeWindowsApi.parse_sddl(security.directory_sddl(user_sid)))
    end

    it 'creates the temporary file with a private descriptor and a random name' do
      store.save('data')
      store.save('data')

      created = fake.calls_to(:create_file)
      expect(created.size).to eq(2)
      created.each do |(_, path, sddl)|
        expect(path).to match(/\A#{Regexp.escape(directory)}\\ksm-cache-[0-9a-f]{32}\.tmp\z/)
        expect(sddl).to eq(private_file_sddl)
      end
      expect(created[0][1]).not_to eq(created[1][1])
    end

    it 'gives the entry the private descriptor of the temporary file' do
      store.save('data')

      expect(fake.node(entry).security).to eq(FakeWindowsApi.parse_sddl(private_file_sddl))
      expect(security.private_descriptor?(fake.node(entry).security, user_sid)).to be true
    end

    it 'uses an existing private cache folder' do
      fake.make_directory(directory, private_folder_sddl)

      expect(store.save('data')).to eq(4)
      expect(fake.calls_to(:create_directory).size).to eq(1)
      expect(store.read).to eq('data')
    end

    it 'checks the temporary file before it writes data' do
      store.save('old data')
      fake.after_call(:create_file) do |api, path, _sddl, _handle|
        api.set_security(path, "O:#{user_sid}D:P(A;;FA;;;#{user_sid})(A;;FA;;;WD)")
      end

      expect(store.save('new data')).to be_nil
      expect(fake.calls_to(:write).size).to eq(1)
      expect(store.read).to eq('old data')
      expect(temp_files).to be_empty
    end

    it 'checks the security of the temporary file after it creates the file' do
      store.save('data')
      names = fake.call_names
      create = names.index(:create_file)

      expect(names[create + 1..].take_while { |name| name != :write }).to include(:attributes, :file_id, :security)
    end

    it 'writes and flushes the temporary file before it replaces the entry' do
      store.save('data')
      start = fake.call_names.index(:create_file)
      steps = fake.calls[start..].reject { |name, *| %i[attributes file_id security].include?(name) }.take(5)
      temp = steps.first[1]

      expect(steps).to eq([[:create_file, temp, private_file_sddl], [:write, temp, 'data'], [:flush, temp],
                           [:replace, temp, entry], [:close, entry]])
    end

    %i[write flush replace].each do |method|
      context "when #{method} fails" do
        before do
          save_old_entry
          fake.fail_call(method, 112)
        end

        it 'keeps the previous entry and removes the temporary file' do
          expect(store.save('new data')).to be_nil

          expect(fake.file_data(entry)).to eq('old data')
          expect(fake.children(directory)).to eq(['ksm_cache.bin'])
          expect(store.read).to eq('old data')
        end

        it 'warns with KSM_DEBUG' do
          debug_on

          expect { store.save('new data') }.to output("Failed to write cache\n").to_stderr
        end

        it 'does not warn without KSM_DEBUG' do
          expect { store.save('new data') }.not_to output.to_stderr
        end
      end
    end

    it 'does not replace the entry after a write failure' do
      save_old_entry
      fake.fail_call(:write, 112)
      store.save('new data')

      expect(fake.calls_to(:replace).size).to eq(1)
    end

    it 'ignores a failure to remove the temporary file' do
      save_old_entry
      fake.fail_call(:flush, 5)
      fake.fail_call(:delete, 5)
      debug_on

      expect { expect(store.save('new data')).to be_nil }.to output("Failed to write cache\n").to_stderr
      expect(fake.file_data(entry)).to eq('old data')
    end

    it 'warns when it cannot create the temporary file' do
      debug_on
      fake.fail_call(:create_file, 80)

      expect { expect(store.save('data')).to be_nil }.to output("Failed to write cache\n").to_stderr
      expect(fake.calls_to(:delete)).to be_empty
    end

    it 'keeps the previous entry when another reader blocks the replacement' do
      save_old_entry
      reader = fake.hold_open(entry, share_delete: false)

      expect(store.save('new data')).to be_nil
      expect(fake.read(reader, 100)).to eq('old data')
      expect(fake.children(directory)).to eq(['ksm_cache.bin'])
    ensure
      fake.close(reader) if reader
    end

    it 'lets a reader of the old entry finish with the old data' do
      save_old_entry
      reader = fake.hold_open(entry)

      store.save('new data')

      expect(fake.read(reader, 100)).to eq('old data')
      expect(store.read).to eq('new data')
    ensure
      fake.close(reader) if reader
    end

    it 'keeps a complete entry when another writer replaces it at the same time' do
      other = described_class.new(fake)
      nested = false
      fake.before_call(:replace) do
        next if nested

        nested = true
        expect(other.save('second writer data')).to eq(18)
        expect(store.read).to eq('second writer data')
      end

      expect(store.save('first')).to eq(5)
      expect(store.read).to eq('first')
      expect(temp_files).to be_empty
    end

    # After the rename, the writer handle shares nothing until the writer closes it, so a reader gets a miss.
    it 'shows a reader the old entry until the replacement completes' do
      save_old_entry
      seen = []
      fake.before_call(:flush) { seen << store.read }
      fake.after_call(:replace) { seen << store.read }

      store.save('new data')

      expect(seen).to eq(['old data', nil])
      expect(store.read).to eq('new data')
    end

    it 'keeps the new entry when an error follows a completed rename' do
      save_old_entry
      fake.fail_call(:replace, after: true)

      expect(store.save('new data')).to be_nil
      expect(fake.calls_to(:delete)).to be_empty
      expect(fake.children(directory)).to eq(['ksm_cache.bin'])
      expect(store.read).to eq('new data')
    end

    it 'deletes nothing when it cannot read the name of the temporary file' do
      save_old_entry
      fake.fail_call(:flush, 112)
      fake.before_call(:final_path) do |_api, handle|
        raise FakeWindowsApi::NativeError.new('GetFinalPathNameByHandleW', 5) if handle.opened_by == :create_file
      end

      expect(store.save('new data')).to be_nil
      expect(fake.calls_to(:delete)).to be_empty
      expect(temp_files.size).to eq(1)
      expect(store.read).to eq('old data')
    end

    # A signal handler can raise an exception that is not a StandardError, for example Interrupt.
    it 'closes the temporary file when an exception that is not a StandardError stops the cleanup' do
      halt = Class.new(Exception) # rubocop:disable Lint/InheritException
      save_old_entry
      fake.fail_call(:flush, 112)
      fake.before_call(:final_path) { |_api, handle| raise halt if handle.opened_by == :create_file }

      expect { store.save('new data') }.to raise_error(halt)
      expect(fake.open_handle_count).to eq(0)
      expect(store.read).to eq('old data')
    end

    it 'converts nil data to an empty entry' do
      expect(store.save(nil)).to eq(0)
      expect(store.read).to eq('')
    end
  end

  describe 'read errors' do
    before { save_old_entry }

    it 'returns nil and warns with KSM_DEBUG when the read fails' do
      debug_on
      fake.fail_call(:read, 23)

      expect { expect(store.read).to be_nil }.to output("Failed to read cache\n").to_stderr
    end

    it 'returns nil without a warning when KSM_DEBUG is not set' do
      fake.fail_call(:read, 23)

      expect { expect(store.read).to be_nil }.not_to output.to_stderr
    end

    it 'returns nil for a short read' do
      debug_on
      fake.override(:read) { |_handle, size| 'x' * (size - 1) }

      expect { expect(store.read).to be_nil }.to output("Failed to read cache\n").to_stderr
    end

    it 'returns nil and warns when the entry cannot be opened' do
      debug_on
      fake.fail_call(:open_file, 5)

      expect { expect(store.read).to be_nil }.to output("Failed to read cache\n").to_stderr
    end

    it 'returns nil for a folder at the entry path' do
      fake.remove_path(entry)
      fake.make_directory(entry, private_folder_sddl)

      expect(store.read).to be_nil
      expect(store.exists?).to be false
    end

    it 'does not warn from exists? when the entry cannot be opened' do
      debug_on
      fake.fail_call(:open_file, 5)

      expect { expect(store.exists?).to be false }.not_to output.to_stderr
    end

    it 'rescues an unexpected error and does not show its message' do
      debug_on
      fake.fail_call(:size, error: RuntimeError.new('secret detail'))

      expect { expect(store.read).to be_nil }.to output("Failed to read cache\n").to_stderr
    end
  end

  describe 'delete' do
    it 'removes the entry and returns 1, as File.delete does' do
      save_old_entry

      expect(store.delete).to eq(1)
      expect(fake.exist?(entry)).to be false
      expect(store.read).to be_nil
      expect(store.exists?).to be false
    end

    it 'opens the entry for delete access and checks it first' do
      save_old_entry
      store.delete
      names = fake.call_names

      expect(fake.calls_to(:open_file).last).to eq([:open_file, entry, :delete])
      expect(names.rindex(:security)).to be < names.rindex(:delete)
    end

    it 'returns nil when there is no entry' do
      store.save('data')
      store.delete

      expect(store.delete).to be_nil
    end

    it 'keeps the cache folder' do
      save_old_entry
      store.delete

      expect(fake.exist?(directory)).to be true
    end

    it 'warns with KSM_DEBUG when the delete fails' do
      save_old_entry
      debug_on
      fake.fail_call(:delete, 5)

      expect { expect(store.delete).to be_nil }.to output("Failed to delete cache\n").to_stderr
      expect(fake.file_data(entry)).to eq('old data')
    end

    it 'does not delete an entry that fails the checks' do
      save_old_entry
      fake.set_security(entry, "O:#{user_sid}D:P(A;;FA;;;#{user_sid})(A;;FA;;;WD)")

      expect(store.delete).to be_nil
      expect(fake.exist?(entry)).to be true
    end

    # A skip returns nil, as a missing entry does. So these examples also check that no call after the save
    # opens or deletes the entry.
    {
      'the cache folder' => %i[directory private_security],
      'a parent folder' => %i[app_data component_rights]
    }.each do |name, (folder, reason)|
      it "does not open or delete the entry when #{name} fails the checks" do
        allow(KeeperSecretsManager::Cache).to receive(:native_windows?).and_return(true)
        allow(described_class).to receive(:default).and_return(store)
        save_old_entry
        ace = FakeWindowsApi::Ace.new(type: 0, flags: 0, mask: 0x001F_01FF, sid: other_sid)
        fake.node(send(folder)).security[:dacl] << ace
        saved = fake.calls.size

        expect(store.diagnose).to eq(reason)
        expect(store.delete).to be_nil
        expect(KeeperSecretsManager::Cache.clear_cache).to be_nil
        expect(fake.call_names.drop(saved)).not_to include(:open_file, :delete)
        expect(fake.exist?(entry)).to be true
      end
    end

    it 'does not follow a link at the entry path' do
      store.diagnose(create: true)
      target = "#{local}\\target.bin"
      fake.make_file(target, 'target data')
      fake.make_link(entry, target)

      expect(store.delete).to be_nil
      expect(fake.node(entry).kind).to eq(:link)
      expect(fake.file_data(target)).to eq('target data')
    end
  end

  describe 'missing cache folder' do
    it 'does not create the folder to read, check or delete' do
      expect(store.read).to be_nil
      expect(store.exists?).to be false
      expect(store.delete).to be_nil

      expect(fake.calls_to(:create_directory)).to be_empty
      expect(fake.exist?(directory)).to be false
    end

    it 'reports the missing folder' do
      expect(store.diagnose).to eq(:not_found)
    end

    it 'creates the folder only to save' do
      expect(store.diagnose(create: true)).to eq(:ok)
      expect(fake.exist?(directory)).to be true
    end

    it 'does not warn for a missing folder or entry' do
      debug_on

      expect do
        store.read
        store.exists?
        store.delete
        store.diagnose(create: true)
        store.read
        store.delete
      end.not_to output.to_stderr
    end
  end

  describe 'skip reasons' do
    it 'reports :ok for the default profile' do
      expect(store.diagnose(create: true)).to eq(:ok)
    end

    context 'with KSM_CACHE_DIR' do
      it 'skips the store for a nonblank value and makes no native call' do
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return('D:\\cache')

        expect_silent_skip(:override)
        expect(fake.calls).to be_empty
      end

      ['', ' ', "  \t"].each do |value|
        it "uses the store for #{value.inspect}" do
          allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(value)

          expect(store.save('data')).to eq(4)
          expect(store.read).to eq('data')
        end
      end
    end

    it 'skips the store when the native backend is not available' do
      unavailable = described_class.new(nil)
      debug_on

      expect(unavailable.diagnose(create: true)).to eq(:backend_unavailable)
      expect do
        expect(unavailable.save('data')).to be_nil
        expect(unavailable.read).to be_nil
        expect(unavailable.exists?).to be false
        expect(unavailable.delete).to be_nil
      end.not_to output.to_stderr
    end

    it 'skips the store when the thread impersonates another account' do
      fake.impersonating = true

      expect_silent_skip(:impersonation)
      expect(fake.call_names.uniq).to eq([:impersonating?])
    end

    {
      'LocalSystem' => 'S-1-5-18',
      'LocalService' => 'S-1-5-19',
      'NetworkService' => 'S-1-5-20',
      'an NT SERVICE account' => 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
      'an IIS application pool' => 'S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415',
      'a built-in group' => 'S-1-5-32-544',
      'a domain SID without a relative ID' => 'S-1-5-21-1004336348-1177238915-682003330',
      'a SID with a line feed' => "S-1-5-21-1004336348-1177238915-682003330-1001\n",
      'a nil SID' => nil
    }.each do |name, sid|
      it "skips the store for #{name}" do
        fake.user_sid = sid

        expect_silent_skip(:unsupported_identity)
        expect(fake.call_names).not_to include(:profile_directory)
      end
    end

    {
      'a local or domain account' => 'S-1-5-21-1004336348-1177238915-682003330-1001',
      'a built-in Administrator account' => 'S-1-5-21-1004336348-1177238915-682003330-500',
      'a Microsoft Entra ID account' => 'S-1-12-1-2700000001-1234567890-3000000002-4000000003'
    }.each do |name, sid|
      it "uses the store for #{name}" do
        api = FakeWindowsApi.new(user_sid: sid)
        windows_store = described_class.new(api)

        expect(windows_store.save('data')).to eq(4)
        expect(windows_store.read).to eq('data')
        expect(api.node(api.entry_path).security[:owner]).to eq(sid)
        expect(api.open_handle_count).to eq(0)
      end
    end

    context 'with the cache location' do
      {
        'a UNC profile' => '\\\\server\\share\\alice',
        'a long path prefix' => '\\\\?\\C:\\Users\\alice',
        'forward slashes' => 'C:/Users/alice',
        'a forward slash after the drive' => 'C:\\Users/alice',
        'a parent folder component' => 'C:\\Users\\bob\\..\\alice',
        'a current folder component' => 'C:\\Users\\.\\alice',
        'an empty component' => 'C:\\Users\\\\alice',
        'two trailing backslashes' => 'C:\\Users\\alice\\\\',
        'a trailing dot' => 'C:\\Users\\alice.',
        'a trailing space' => 'C:\\Users\\alice ',
        'a trailing dot in a middle component' => 'C:\\Users.\\alice',
        'a stream name' => 'C:\\Users\\alice:stream',
        'a relative profile' => 'Users\\alice',
        'a drive-relative profile' => 'C:Users\\alice',
        'the drive root' => 'C:\\',
        'an empty profile' => '',
        'a nil profile' => nil
      }.each do |name, profile_path|
        it "skips the store for #{name}" do
          fake.profile = profile_path

          expect_silent_skip(:location)
          expect(fake.call_names).not_to include(:open_directory)
        end
      end

      it 'uses a profile with a trailing backslash' do
        path = entry
        fake.profile = "#{profile}\\"

        expect(store.save('data')).to eq(4)
        expect(fake.exist?(path)).to be true
      end

      it 'accepts a profile path in another case' do
        save_old_entry
        fake.profile = profile.upcase

        expect(store.read).to eq('old data')
      end

      it 'uses AppData\\Local in the profile and not the LOCALAPPDATA variable' do
        allow(ENV).to receive(:[]).with('LOCALAPPDATA').and_return('C:\\ProgramData\\alice')

        expect(store.save('data')).to eq(4)
        expect(fake.file_data(entry)).to eq('data')
        expect(handle_paths(:open_directory)).to eq(components + [directory])
        expect(ENV).not_to have_received(:[]).with('LOCALAPPDATA')
      end

      it 'skips the store silently when a folder on the path is missing' do
        fake.profile = 'C:\\Users\\carol'

        expect_silent_skip(:location_missing)
      end
    end

    it 'checks the drive type of the base drive root' do
      store.diagnose

      expect(fake.calls_to(:drive_type)).to eq([[:drive_type, 'C:\\']])
    end

    { 'a network drive' => 4, 'a removable drive' => 2, 'a RAM disk' => 6, 'a missing drive' => 1 }
      .each do |name, type|
      it "skips the store on #{name}" do
        fake.set_volume_info('C:', drive_type: type)

        expect_silent_skip(:not_fixed_drive)
      end
    end

    %w[ReFS FAT32 exFAT].each do |file_system|
      it "skips the store on #{file_system}" do
        fake.set_volume_info('C:', file_system: file_system)

        expect_silent_skip(:not_ntfs)
      end
    end

    it 'accepts the file system name without case' do
      fake.set_volume_info('C:', file_system: 'ntfs')

      expect(store.diagnose(create: true)).to eq(:ok)
    end

    describe 'parent folder checks' do
      %w[C:\\Users profile app_data local].each do |name|
        it "skips the store for a junction at #{name}" do
          path = name.start_with?('C:') ? name : send(name)
          fake.make_junction(path)

          expect_silent_skip(:component_type)
        end
      end

      it 'skips the store for a junction at the drive root' do
        fake.make_junction('C:\\')

        expect_silent_skip(:component_type)
      end

      it 'skips the store for a folder link on the path' do
        fake.make_directory('C:\\Data', FakeWindowsApi.default_sddl(user_sid)[:profile])
        fake.make_directory('C:\\Data\\Local')
        fake.make_link(app_data, 'C:\\Data', directory: true)

        expect_silent_skip(:component_type)
        expect(fake.exist?('C:\\Data\\Local\\ksm-ruby-cache')).to be false
      end

      it 'skips the store when a parent folder is a file' do
        fake.set_attributes(app_data, FakeWindowsApi::ARCHIVE)

        expect_silent_skip(:component_type)
      end

      it 'opens every folder from the drive root to the base' do
        store.diagnose

        expect(handle_paths(:open_directory).take(5)).to eq(components)
      end

      [FakeWindowsApi::OTHER_USER_SID, FakeWindowsApi::USERS_SID, FakeWindowsApi::EVERYONE_SID].each do |owner|
        it "skips the store when #{owner} owns a parent folder" do
          fake.set_security(app_data, inherited_sddl.sub("O:#{user_sid}", "O:#{owner}"))

          expect_silent_skip(:component_owner)
        end
      end

      { 'LocalSystem' => 'SY', 'Administrators' => 'BA', 'TrustedInstaller' => 'TI' }.each do |name, owner|
        it "accepts #{name} as owner of a parent folder" do
          fake.set_security(app_data, inherited_sddl.sub("O:#{user_sid}", "O:#{owner}"))

          expect(store.diagnose(create: true)).to eq(:ok)
        end
      end

      it 'skips the store for a NULL DACL on a parent folder' do
        fake.set_raw_security(local, owner: user_sid, control: 0x8000, dacl: nil)

        expect_silent_skip(:component_dacl)
      end

      it 'skips the store for an entry type that it does not know on a parent folder' do
        sec = FakeWindowsApi.parse_sddl(inherited_sddl)
        sec[:dacl] << FakeWindowsApi::Ace.new(type: 0x11, flags: 0, mask: 1, sid: nil)
        fake.set_raw_security(app_data, sec)

        expect_silent_skip(:component_ace)
      end

      %w[WD AU BU].each do |sid|
        { 'Modify' => '0x1301bf', 'Full control' => 'FA', 'FILE_DELETE_CHILD' => '0x40', 'WRITE_DAC' => 'WD',
          'DELETE' => 'SD', 'WRITE_OWNER' => 'WO', 'GENERIC_ALL' => 'GA' }.each do |right, code|
          it "skips the store when #{sid} has #{right} on a parent folder" do
            fake.set_security(app_data, "#{inherited_sddl}(A;;#{code};;;#{sid})")

            expect_silent_skip(:component_rights)
          end
        end
      end

      it 'checks every parent folder below the drive root for replace rights' do
        components.drop(1).each do |path|
          api = FakeWindowsApi.new
          sec = api.node(path).security
          sec[:dacl] << FakeWindowsApi::Ace.new(type: 0, flags: 0, mask: 0x0013_01BF, sid: FakeWindowsApi::EVERYONE_SID)

          expect(described_class.new(api).diagnose(create: true)).to eq(:component_rights), path
          expect(api.open_handle_count).to eq(0)
        end
      end

      it 'accepts DELETE and Modify for other accounts on the drive root' do
        fake.set_security('C:\\', "#{FakeWindowsApi.default_sddl(user_sid)[:root]}(A;;0x1301bf;;;AU)(A;;SD;;;WD)")

        expect(store.diagnose(create: true)).to eq(:ok)
      end

      { 'Full control' => 'FA', 'FILE_DELETE_CHILD' => '0x40', 'WRITE_DAC' => 'WD', 'WRITE_OWNER' => 'WO',
        'GENERIC_ALL' => 'GA' }.each do |right, code|
        it "skips the store when another account has #{right} on the drive root" do
          fake.set_security('C:\\', "#{FakeWindowsApi.default_sddl(user_sid)[:root]}(A;;#{code};;;AU)")

          expect_silent_skip(:component_rights)
        end
      end

      it 'checks the owner of the drive root' do
        fake.set_security('C:\\', FakeWindowsApi.default_sddl(user_sid)[:root].sub('O:TI', "O:#{other_sid}"))

        expect_silent_skip(:component_owner)
      end

      it 'skips the store when another user has full control of a parent folder' do
        fake.set_security(profile, "#{FakeWindowsApi.default_sddl(user_sid)[:profile]}(A;OICI;FA;;;#{other_sid})")

        expect_silent_skip(:component_rights)
      end

      it 'ignores deny entries on a parent folder' do
        fake.set_security(app_data, "#{inherited_sddl}(D;;FA;;;WD)(D;OICI;SD;;;AU)")

        expect(store.diagnose(create: true)).to eq(:ok)
      end

      it 'ignores inherit-only entries on a parent folder' do
        fake.set_security(app_data, "#{inherited_sddl}(A;OICIIO;FA;;;WD)(A;CIIO;0x1301bf;;;AU)")

        expect(store.diagnose(create: true)).to eq(:ok)
      end

      it 'ignores CREATOR OWNER and OWNER RIGHTS entries on a parent folder' do
        fake.set_security(app_data, "#{inherited_sddl}(A;OICIIO;GA;;;CO)(A;;FA;;;CO)(A;;FA;;;OW)")

        expect(store.diagnose(create: true)).to eq(:ok)
      end

      it 'accepts read and create rights for other accounts on a parent folder' do
        fake.set_security(app_data, "#{inherited_sddl}(A;;0x1200a9;;;WD)(A;;0x6;;;AU)(A;;GRGX;;;BU)")

        expect(store.diagnose(create: true)).to eq(:ok)
      end

      it 'skips the store when a parent folder is on another volume' do
        fake.set_volume(app_data, 0x5555)

        expect_silent_skip(:volume_change)
      end

      it 'uses the volume of the drive root' do
        store.diagnose

        expect(fake.call_names.index(:file_system_name)).to be < fake.call_names.index(:security)
      end
    end

    describe 'cache folder checks' do
      it 'skips the store for a junction at the cache folder' do
        fake.make_directory(directory, private_folder_sddl)
        fake.make_junction(directory)

        expect_silent_skip(:private_type)
      end

      it 'skips the store for a link at the cache folder' do
        fake.make_link(directory, 'C:\\Users', directory: true)
        fake.set_security(directory, private_folder_sddl)

        expect_silent_skip(:private_type)
      end

      it 'skips the store for a file at the cache folder path' do
        fake.make_file(directory)

        expect_silent_skip(:private_type)
      end

      {
        'an entry for another account' => ->(sid, other) { "O:#{sid}D:P(A;OICI;FA;;;#{sid})(A;OICI;FR;;;#{other})" },
        'an entry for Everyone' => ->(sid, _) { "O:#{sid}D:P(A;OICI;FA;;;#{sid})(A;OICI;0x1200a9;;;WD)" },
        'an entry for Administrators' => ->(sid, _) { "O:#{sid}D:P(A;OICI;FA;;;#{sid})(A;OICI;FA;;;BA)" },
        'an inherited entry' => ->(sid, _) { "O:#{sid}D:P(A;OICIID;FA;;;#{sid})(A;OICI;FA;;;SY)" },
        'a DACL that is not protected' => ->(sid, _) { "O:#{sid}D:(A;OICI;FA;;;#{sid})(A;OICI;FA;;;SY)" },
        'the inherited default DACL' => ->(sid, _) { FakeWindowsApi.default_sddl(sid)[:inherited] },
        'another owner' => ->(sid, other) { "O:#{other}D:P(A;OICI;FA;;;#{sid})(A;OICI;FA;;;SY)" },
        'Administrators as owner' => ->(sid, _) { "O:BAD:P(A;OICI;FA;;;#{sid})(A;OICI;FA;;;SY)" },
        'a deny entry' => ->(sid, other) { "O:#{sid}D:P(A;OICI;FA;;;#{sid})(D;OICI;FA;;;#{other})" },
        'an empty DACL' => ->(sid, _) { "O:#{sid}D:P" }
      }.each do |name, build|
        it "skips the store for a cache folder with #{name}" do
          fake.make_directory(directory, build.call(user_sid, other_sid))

          expect_silent_skip(:private_security)
        end
      end

      it 'skips the store for a cache folder with a NULL DACL' do
        fake.make_directory(directory, private_folder_sddl)
        fake.set_raw_security(directory, owner: user_sid, control: 0x9000, dacl: nil)

        expect_silent_skip(:private_security)
      end

      it 'skips the store when the cache folder is on another volume' do
        fake.make_directory(directory, private_folder_sddl)
        fake.set_volume(directory, 0x5555)

        expect_silent_skip(:volume_change)
      end

      it 'skips the store when the final path of the cache folder differs' do
        fake.make_directory(directory, private_folder_sddl)
        fake.override_final_path(directory, 'D:\\Other\\ksm-ruby-cache')

        expect_silent_skip(:path_mismatch)
      end

      it 'skips the store on a SUBST drive' do
        fake.subst('S:', 'C:\\Users')
        fake.profile = 'S:\\alice'

        expect_silent_skip(:path_mismatch)
      end

      it 'accepts a final path that differs only in case' do
        fake.make_directory(directory, private_folder_sddl)
        fake.override_final_path(directory, directory.upcase)

        expect(store.save('data')).to eq(4)
      end
    end

    describe 'entry checks' do
      before { save_old_entry }

      def expect_entry_rejected
        debug_on
        expect do
          expect(store.read).to be_nil
          expect(store.exists?).to be false
          expect(store.delete).to be_nil
        end.not_to output.to_stderr
        expect(fake.exist?(entry)).to be true
      end

      {
        'an entry for another account' => ->(sid, other) { "O:#{sid}D:P(A;;FA;;;#{sid})(A;;FR;;;#{other})" },
        'an entry for Everyone' => ->(sid, _) { "O:#{sid}D:P(A;;FA;;;#{sid})(A;;FR;;;WD)" },
        'an inherited entry' => ->(sid, _) { "O:#{sid}D:P(A;ID;FA;;;#{sid})" },
        'a DACL that is not protected' => ->(sid, _) { "O:#{sid}D:(A;;FA;;;#{sid})(A;;FA;;;SY)" },
        'another owner' => ->(sid, other) { "O:#{other}D:P(A;;FA;;;#{sid})(A;;FA;;;SY)" },
        'a deny entry' => ->(sid, other) { "O:#{sid}D:P(A;;FA;;;#{sid})(D;;FA;;;#{other})" }
      }.each do |name, build|
        it "rejects a cache file with #{name}" do
          fake.set_security(entry, build.call(user_sid, other_sid))

          expect_entry_rejected
        end
      end

      it 'rejects a cache file with a NULL DACL' do
        fake.set_raw_security(entry, owner: user_sid, control: 0x9000, dacl: nil)

        expect_entry_rejected
      end

      it 'rejects a cache file with the folder attribute' do
        fake.set_attributes(entry, FakeWindowsApi::DIRECTORY)

        expect_entry_rejected
      end

      it 'rejects a cache file on another volume' do
        fake.set_volume(entry, 0x5555)

        expect_entry_rejected
      end

      it 'rejects a cache file with a second name' do
        fake.make_hard_link("#{local}\\copy.bin", entry)

        expect_entry_rejected
        expect(fake.calls_to(:read)).to be_empty
      end

      it 'replaces a cache file with a second name and keeps the other name' do
        other = "#{local}\\copy.bin"
        fake.make_hard_link(other, entry)

        expect(store.save('new data')).to eq(8)
        expect(store.read).to eq('new data')
        expect(fake.file_data(other)).to eq('old data')
      end

      it 'does not check the link count of the cache folder' do
        fake.node(directory).links = 2

        expect(store.read).to eq('old data')
      end

      it 'does not read a link at the entry path' do
        target = "#{local}\\target.bin"
        fake.make_file(target, 'target data')
        fake.make_link(entry, target)

        expect(store.read).to be_nil
        expect(store.exists?).to be false
        expect(fake.calls_to(:read)).to be_empty
      end

      it 'does not read or delete a link with a private descriptor at the entry path' do
        target = "#{local}\\target.bin"
        fake.make_file(target, 'target data')
        fake.make_link(entry, target)
        fake.set_security(entry, private_file_sddl)

        expect_entry_rejected
        expect(fake.node(entry).kind).to eq(:link)
        expect(fake.calls_to(:read)).to be_empty
      end

      it 'replaces a link at the entry path without a change to its target' do
        target = "#{local}\\target.bin"
        fake.make_file(target, 'target data')
        fake.make_link(entry, target)

        expect(store.save('new data')).to eq(8)
        expect(fake.node(entry).kind).to eq(:file)
        expect(store.read).to eq('new data')
        expect(fake.file_data(target)).to eq('target data')
      end

      it 'opens the entry for read and probe access' do
        store.read
        store.exists?

        expect(fake.calls_to(:open_file)).to eq([[:open_file, entry, :read], [:open_file, entry, :probe]])
      end

      it 'checks the entry before it reads data' do
        store.read
        names = fake.call_names

        expect(names.rindex(:security)).to be < names.index(:size)
      end
    end

    it 'does not warn for a policy skip with KSM_DEBUG' do
      fake.set_volume_info('C:', drive_type: 4)

      expect_silent_skip(:not_fixed_drive)
    end
  end

  describe 'native errors during the checks' do
    it 'returns nil and warns with KSM_DEBUG when a parent folder cannot be opened' do
      debug_on
      fake.fail_call(:open_directory, 5, times: :always)

      expect { expect(store.save('data')).to be_nil }.to output("Failed to write cache\n").to_stderr
      expect(store.diagnose).to eq(:error)
    end

    it 'closes the open parent folders when a later check raises' do
      fake.fail_call(:security, error: RuntimeError.new('boom'))

      expect(store.read).to be_nil
      expect(fake.open_handle_count).to eq(0)
    end

    it 'returns nil when the cache folder cannot be created' do
      fake.fail_call(:create_directory, 5)

      expect(store.save('data')).to be_nil
      expect(fake.calls_to(:create_file)).to be_empty
    end

    it 'returns nil and warns with KSM_DEBUG when the cache folder cannot be opened' do
      store.save('data')
      debug_on
      fake.before_call(:open_directory) do |_api, path|
        raise FakeWindowsApi::NativeError.new('CreateFileW', 5) if path.casecmp?(directory)
      end

      expect { expect(store.read).to be_nil }.to output("Failed to read cache\n").to_stderr
      expect(store.diagnose).to eq(:error)
    end
  end

  describe 'asynchronous exceptions during a save' do
    %i[open_directory create_file].each do |method|
      it "closes every handle and then raises an exception that arrives after #{method}" do
        raise_once_after(method)

        expect { store.save('data') }.to raise_error(stop)
        expect(fake.open_handle_count).to eq(0)
        expect(temp_files).to be_empty
      end
    end

    it 'keeps the new entry when an exception arrives right after the rename' do
      save_old_entry
      raise_once_after(:replace)

      expect { store.save('new data') }.to raise_error(stop)
      expect(store.read).to eq('new data')
      expect(fake.children(directory)).to eq(['ksm_cache.bin'])
    end
  end

  describe 'asynchronous exceptions during other operations' do
    it 'closes every handle and then raises an exception that arrives after the entry opens' do
      save_old_entry
      raise_once_after(:open_file)

      expect { store.read }.to raise_error(stop)
      expect(fake.open_handle_count).to eq(0)
    end

    it 'raises an exception that arrives during diagnose' do
      raise_once_after(:open_directory)

      expect { store.diagnose(create: true) }.to raise_error(stop)
      expect(fake.open_handle_count).to eq(0)
    end

    it 'raises an exception that arrives during the profile lookup of display_path' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(fake)
      raise_once_after(:profile_directory)

      expect { described_class.display_path }.to raise_error(stop)
    end
  end

  # The default Timeout raises an exception that is not a StandardError.
  describe 'asynchronous exceptions that are not a StandardError' do
    let(:stop) { Class.new(Exception) } # rubocop:disable Lint/InheritException

    it 'closes every handle and then raises an exception that arrives during a save' do
      raise_once_after(:open_directory)

      expect { store.save('data') }.to raise_error(stop)
      expect(fake.open_handle_count).to eq(0)
    end

    it 'closes every handle and then raises an exception that arrives during diagnose' do
      raise_once_after(:open_directory)

      expect { store.diagnose(create: true) }.to raise_error(stop)
      expect(fake.open_handle_count).to eq(0)
    end
  end

  describe 'handles' do
    it 'closes every handle after each operation' do
      %i[save read exists? delete].each do |operation|
        operation == :save ? store.save('data') : store.public_send(operation)

        expect(fake.open_handle_count).to eq(0), operation.to_s
      end
    end

    it 'closes handles in the reverse order of opening' do
      store.diagnose(create: true)
      opened = handle_paths(:open_directory)

      expect(handle_paths(:close)).to eq(opened.reverse)
    end

    it 'keeps the parent folders and the cache folder open until the save ends' do
      pinned = nil
      fake.before_call(:replace) { |api| pinned = api.pinned_paths }

      store.save('data')

      expect(pinned).to eq(components + [directory])
      expect(fake.pinned_paths).to be_empty
    end

    it 'keeps the parent folders open while it reads the entry' do
      store.save('data')
      pinned = nil
      fake.before_call(:read) { |api| pinned = api.pinned_paths }

      store.read

      expect(pinned).to eq(components + [directory])
    end

    it 'stops another process from renaming a parent folder during a save' do
      error = nil
      fake.before_call(:write) do |api|
        api.rename_path(app_data, "#{profile}\\Moved")
      rescue FakeWindowsApi::NativeError => e
        error = e
      end

      expect(store.save('data')).to eq(4)
      expect(error.code).to eq(FakeWindowsApi::ERROR_SHARING_VIOLATION)
      expect(fake.exist?(entry)).to be true
    end

    it 'closes the temporary file handle after a failure' do
      fake.fail_call(:replace, 5)

      store.save('data')

      expect(handle_paths(:close)).to include(a_string_matching(/ksm-cache-[0-9a-f]{32}\.tmp\z/))
    end

    it 'closes handles after a skip' do
      fake.set_security(local, "#{inherited_sddl}(A;;FA;;;WD)")

      store.save('data')

      expect(fake.calls_to(:close).size).to eq(fake.calls_to(:open_directory).size)
    end
  end

  describe '.default' do
    it 'uses the loaded native backend' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(fake)

      expect(described_class.default.save('data')).to eq(4)
      expect(fake.file_data(entry)).to eq('data')
    end

    it 'skips the store when the native backend does not load' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(nil)

      expect(described_class.default.diagnose).to eq(:backend_unavailable)
    end
  end

  describe '.display_path' do
    it 'uses AppData\\Local in the native profile folder' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(fake)
      allow(ENV).to receive(:[]).with('LOCALAPPDATA').and_return('D:\\Other')

      expect(described_class.display_path).to eq("#{local}\\ksm-ruby-cache\\ksm_cache.bin")
    end

    it 'uses LOCALAPPDATA when the native profile call fails' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(fake)
      fake.fail_call(:profile_directory, 2)
      allow(ENV).to receive(:[]).with('LOCALAPPDATA').and_return('D:\\Local')

      expect(described_class.display_path).to eq('D:\\Local\\ksm-ruby-cache\\ksm_cache.bin')
    end

    it 'uses LOCALAPPDATA when the native profile is blank' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(fake)
      fake.profile = ' '
      allow(ENV).to receive(:[]).with('LOCALAPPDATA').and_return('D:\\Local')

      expect(described_class.display_path).to eq('D:\\Local\\ksm-ruby-cache\\ksm_cache.bin')
    end

    it 'uses LOCALAPPDATA when the native backend does not load' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(nil)
      allow(ENV).to receive(:[]).with('LOCALAPPDATA').and_return('D:\\Local\\')

      expect(described_class.display_path).to eq('D:\\Local\\ksm-ruby-cache\\ksm_cache.bin')
    end

    it 'uses the home folder when LOCALAPPDATA is blank and the native call fails' do
      allow(KeeperSecretsManager::Cache::WindowsNative).to receive(:load).and_return(fake)
      fake.fail_call(:profile_directory, 2)
      allow(ENV).to receive(:[]).with('LOCALAPPDATA').and_return(' ')
      allow(Dir).to receive(:home).and_return('C:\\Users\\alice')

      expect(described_class.display_path).to eq('C:\\Users\\alice\\ksm-ruby-cache\\ksm_cache.bin')
    end
  end
end

RSpec.describe KeeperSecretsManager::Cache do
  let(:fake) { FakeWindowsApi.new }
  let(:store) { KeeperSecretsManager::Cache::WindowsStore.new(fake) }

  describe '.native_windows?' do
    {
      ['\\', 'x64-mingw-ucrt'] => true,
      ['\\', 'x64-mswin64_140'] => true,
      ['\\', 'i386-mingw32'] => true,
      [nil, 'x86_64-cygwin'] => false,
      [nil, 'x86_64-linux'] => false,
      [nil, 'arm64-darwin24'] => false,
      ['\\', 'java'] => false
    }.each do |(separator, platform), expected|
      it "is #{expected} for #{platform}" do
        stub_const('File::ALT_SEPARATOR', separator)
        stub_const('RUBY_PLATFORM', platform)

        expect(described_class.send(:native_windows?)).to be expected
      end
    end

    it 'is private' do
      expect(described_class).not_to respond_to(:native_windows?)
    end
  end

  context 'on native Windows' do
    before do
      allow(described_class).to receive(:native_windows?).and_return(true)
      allow(described_class::WindowsStore).to receive(:default).and_return(store)
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
    end

    it 'sends each storage call to the Windows store' do
      expect(described_class.cache_exists?).to be false
      expect(described_class.save_cache('data')).to eq(4)
      expect(described_class.cache_exists?).to be true
      expect(described_class.get_cached_data).to eq('data')
      expect(described_class.clear_cache).to eq(1)
      expect(described_class.get_cached_data).to be_nil
      expect(fake.open_handle_count).to eq(0)
    end

    it 'does not use the POSIX file code' do
      expect(described_class).not_to receive(:safe_cache_path)
      expect(Tempfile).not_to receive(:create)

      described_class.save_cache('data')
      described_class.get_cached_data
      described_class.cache_exists?
      described_class.clear_cache
    end

    it 'shows the Windows entry path' do
      allow(described_class::WindowsNative).to receive(:load).and_return(fake)

      expect(described_class.cache_file_path).to eq("#{fake.local_app_data_path}\\ksm-ruby-cache\\ksm_cache.bin")
    end

    it 'shows the override path for KSM_CACHE_DIR and does not use the store' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return('D:\\cache')

      expect(described_class.cache_file_path).to eq(File.join('D:\\cache', 'ksm_cache.bin'))
      expect(described_class.save_cache('data')).to be_nil
      expect(fake.calls).to be_empty
    end
  end
end

RSpec.describe KeeperSecretsManager::CachingPostFunction, 'with the Windows store' do
  let(:fake) { FakeWindowsApi.new }
  let(:url) { 'https://keepersecurity.com/api/rest/sm/v1/get_secret' }
  let(:cache_app_key) { SecureRandom.random_bytes(32) }
  let(:sample_request_json) { '{"clientId":"test-client-id"}' }
  let(:network_error) { KeeperSecretsManager::NetworkError.new('Connection failed') }
  let(:live_response) { ok_response('response data') }
  let(:transmission_key) do
    KeeperSecretsManager::Dto::TransmissionKey.new(
      public_key_id: '10',
      key: SecureRandom.random_bytes(32),
      encrypted_key: SecureRandom.random_bytes(100)
    )
  end
  let(:encrypted_payload) do
    payload = double('EncryptedPayload')
    allow(payload).to receive(:encrypted_payload).and_return('encrypted data')
    allow(payload).to receive(:signature).and_return(SecureRandom.random_bytes(64))
    payload
  end

  before do
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
    allow(KeeperSecretsManager::Cache).to receive(:native_windows?).and_return(true)
    allow(KeeperSecretsManager::Cache::WindowsStore).to receive(:default)
      .and_return(KeeperSecretsManager::Cache::WindowsStore.new(fake))
    allow(described_class).to receive(:make_http_request).and_return(live_response)
  end

  after do
    expect(fake.open_handle_count).to eq(0)
  end

  def post(request_url = url, request_key = transmission_key, app_key: cache_app_key, request_json: sample_request_json)
    described_class.call(request_url, request_key, encrypted_payload, true,
                         app_key: app_key, request_json: request_json)
  end

  def ok_response(data)
    KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
  end

  def go_offline
    allow(described_class).to receive(:make_http_request).and_raise(network_error)
  end

  def expect_original_error(&block)
    expect(&block).to raise_error(KeeperSecretsManager::NetworkError, 'Connection failed') do |error|
      expect(error).to equal(network_error)
    end
  end

  def cached_record_response(request_key, app_key = cache_app_key)
    crypto = KeeperSecretsManager::Crypto
    record_key = crypto.generate_encryption_key_bytes
    record_data = JSON.generate('title' => 'Test record', 'type' => 'login',
                                'fields' => [{ 'type' => 'password', 'value' => ['test password'] }])
    record = {
      'recordUid' => 'test-record-uid',
      'recordKey' => crypto.bytes_to_base64(crypto.encrypt_aes_gcm(record_key, app_key)),
      'data' => crypto.bytes_to_base64(crypto.encrypt_aes_gcm(record_data, record_key)),
      'revision' => 1
    }
    ok_response(crypto.encrypt_aes_gcm(JSON.generate('records' => [record]), request_key.key))
  end

  def bound_config
    config = KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'test.keepersecurity.com',
      'clientId' => 'test-client-id'
    )
    config.save_bytes(KeeperSecretsManager::ConfigKeys::KEY_APP_KEY, cache_app_key)
    config.save_bytes(KeeperSecretsManager::ConfigKeys::KEY_PRIVATE_KEY,
                      KeeperSecretsManager::Crypto.generate_ecc_keys.fetch(:private_key_bytes))
    config
  end

  it 'saves a protected entry in the Windows store and returns the original response' do
    expect(post).to equal(live_response)

    stored = fake.file_data(fake.entry_path)
    expect(stored).not_to be_empty
    expect(stored).not_to include(transmission_key.key, live_response.data, cache_app_key)
    expect(KeeperSecretsManager::Cache.get_cached_data).to eq(stored)
  end

  it 'restores the response and its transmission key offline' do
    post
    stored_key = transmission_key.key
    transmission_key.key = SecureRandom.random_bytes(32)
    go_offline

    result = post
    expect(result.status_code).to eq(200)
    expect(result.data).to eq(live_response.data)
    expect(transmission_key.key).to eq(stored_key)
  end

  it 'raises the original error when no entry exists' do
    go_offline

    expect_original_error { post }
  end

  it 'raises the original error when the store skips the disk cache' do
    post
    fake.set_security(fake.entry_path, "O:#{FakeWindowsApi::USER_SID}D:P(A;;FA;;;WD)")
    go_offline

    expect_original_error { post }
  end

  it 'rejects an entry at its 24-hour expiry' do
    written_at = Time.at(1_800_000_000)
    allow(Time).to receive(:now).and_return(written_at)
    post
    go_offline

    allow(Time).to receive(:now).and_return(written_at + (24 * 60 * 60) - 1)
    expect(post.data).to eq(live_response.data)

    allow(Time).to receive(:now).and_return(written_at + (24 * 60 * 60))
    expect_original_error { post }
  end

  it 'rejects an entry from a different application' do
    post
    go_offline

    expect_original_error { post(app_key: SecureRandom.random_bytes(32)) }
  end

  it 'rejects an entry for different request JSON' do
    post
    go_offline

    expect_original_error { post(request_json: '{"clientId":"other-client-id"}') }
  end

  it 'rejects an entry for a different server URL' do
    post
    go_offline

    expect_original_error { post('https://other.keepersecurity.com/api/rest/sm/v1/get_secret') }
  end

  it 'does not use the cache when a request error has an HTTP status' do
    post
    error = KeeperSecretsManager::NetworkError.new('HTTP error', status_code: 503)
    allow(described_class).to receive(:make_http_request).and_raise(error)

    expect(KeeperSecretsManager::Cache).not_to receive(:get_cached_data)
    expect { post }.to raise_error(KeeperSecretsManager::NetworkError) { |raised| expect(raised).to equal(error) }
  end

  it 'does not cache an unsuccessful response' do
    response = KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 500, data: 'error')
    allow(described_class).to receive(:make_http_request).and_return(response)

    expect(post).to equal(response)
    expect(KeeperSecretsManager::Cache.cache_exists?).to be false
  end

  it 'returns the live response when the Windows store cannot write' do
    fake.fail_call(:write, 112)

    expect(post).to equal(live_response)
    expect(KeeperSecretsManager::Cache.cache_exists?).to be false
  end

  it 'reads encrypted records offline with a new SDK instance' do
    allow(described_class).to receive(:make_http_request) do |_, request_key, *_|
      cached_record_response(request_key)
    end
    config = bound_config
    online = KeeperSecretsManager.new(config: config, custom_post_function: described_class)
    expect(online.get_secrets.map(&:title)).to eq(['Test record'])

    go_offline
    offline = KeeperSecretsManager.new(config: config, custom_post_function: described_class)
    records = offline.get_secrets
    expect(records.map(&:title)).to eq(['Test record'])
    expect(records.map(&:password)).to eq(['test password'])
  end
end

RSpec.describe FakeWindowsApi, 'share rule' do
  let(:fake) { described_class.new }
  let(:path) { "#{fake.local_app_data_path}\\file.bin" }

  before { fake.make_file(path, 'data') }

  def expect_sharing_violation(&block)
    expect(&block).to raise_error(described_class::NativeError) do |error|
      expect(error.code).to eq(described_class::ERROR_SHARING_VIOLATION)
    end
  end

  it 'refuses an open that asks for access that an open handle does not share' do
    fake.hold_open(path, share_delete: false)

    expect_sharing_violation { fake.open_file(path, :delete) }
  end

  it 'refuses an open that does not share the access of an open handle' do
    fake.open_file(path, :delete)

    expect_sharing_violation { fake.hold_open(path, share_delete: false) }
  end

  it 'does not check an open without read, write or delete access' do
    new_path = "#{fake.local_app_data_path}\\new.bin"
    fake.create_file(new_path, "O:#{fake.user_sid}D:P(A;;FA;;;SY)")

    expect_sharing_violation { fake.open_file(new_path, :read) }
    expect(fake.attributes(fake.open_file(new_path, :probe))).to eq(described_class::ARCHIVE)
  end
end
