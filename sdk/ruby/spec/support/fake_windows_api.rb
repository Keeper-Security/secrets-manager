# frozen_string_literal: true

# An in-memory fake of the native Windows API that Cache::WindowsStore uses.
#
# Paths are case-insensitive and use backslashes. Each object in the tree is a Node. A handle keeps a
# reference to its Node, so a reader that opened a file before a replacement keeps the old data.
# Each handle records its access and share flags, and an open that conflicts with an open handle fails
# as it does in CreateFileW. Handles from open_directory do not share delete access, so the fake refuses
# to rename or remove their objects while they are open.
class FakeWindowsApi
  NativeError = KeeperSecretsManager::Cache::WindowsStore::NativeError
  Ace = KeeperSecretsManager::Cache::WindowsSecurity::Ace

  USER_SID = 'S-1-5-21-1004336348-1177238915-682003330-1001'
  OTHER_USER_SID = 'S-1-5-21-1004336348-1177238915-682003330-1002'
  SYSTEM_SID = 'S-1-5-18'
  ADMINISTRATORS_SID = 'S-1-5-32-544'
  USERS_SID = 'S-1-5-32-545'
  AUTHENTICATED_USERS_SID = 'S-1-5-11'
  EVERYONE_SID = 'S-1-1-0'
  CREATOR_OWNER_SID = 'S-1-3-0'
  OWNER_RIGHTS_SID = 'S-1-3-4'
  TRUSTED_INSTALLER_SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

  SID_ALIASES = {
    'SY' => SYSTEM_SID,
    'BA' => ADMINISTRATORS_SID,
    'BU' => USERS_SID,
    'AU' => AUTHENTICATED_USERS_SID,
    'WD' => EVERYONE_SID,
    'CO' => CREATOR_OWNER_SID,
    'OW' => OWNER_RIGHTS_SID,
    'TI' => TRUSTED_INSTALLER_SID # Not a real SDDL alias. It keeps the test SDDL short.
  }.freeze

  RIGHTS = {
    'FA' => 0x001F_01FF, 'FR' => 0x0012_0089, 'FW' => 0x0012_0116, 'FX' => 0x0012_00A0,
    'GA' => 0x1000_0000, 'GX' => 0x2000_0000, 'GW' => 0x4000_0000, 'GR' => 0x8000_0000,
    'SD' => 0x0001_0000, 'RC' => 0x0002_0000, 'WD' => 0x0004_0000, 'WO' => 0x0008_0000,
    'LC' => 0x0000_0004
  }.freeze

  ACE_FLAGS = { 'OI' => 0x01, 'CI' => 0x02, 'NP' => 0x04, 'IO' => 0x08, 'ID' => 0x10 }.freeze
  ACE_TYPES = { 'A' => 0x00, 'D' => 0x01 }.freeze

  SE_DACL_PRESENT = 0x0004
  SE_DACL_AUTO_INHERITED = 0x0400
  SE_DACL_PROTECTED = 0x1000
  SE_SELF_RELATIVE = 0x8000

  DIRECTORY = 0x10
  ARCHIVE = 0x20
  NORMAL = 0x80
  REPARSE_POINT = 0x400

  DRIVE_REMOVABLE = 2
  DRIVE_FIXED = 3
  DRIVE_REMOTE = 4

  ERROR_FILE_NOT_FOUND = 2
  ERROR_PATH_NOT_FOUND = 3
  ERROR_ACCESS_DENIED = 5
  ERROR_SHARING_VIOLATION = 32
  ERROR_FILE_EXISTS = 80
  ERROR_INVALID_PARAMETER = 87

  # Win32 function names for the errors that the fake raises.
  FUNCTIONS = {
    impersonating?: 'OpenThreadToken', process_user_sid: 'GetTokenInformation',
    profile_directory: 'GetUserProfileDirectoryW', drive_type: 'GetDriveTypeW', open_directory: 'CreateFileW',
    create_directory: 'CreateDirectoryW',
    attributes: 'GetFileInformationByHandleEx', file_id: 'GetFileInformationByHandle',
    final_path: 'GetFinalPathNameByHandleW', file_system_name: 'GetVolumeInformationByHandleW',
    security: 'GetSecurityInfo', create_file: 'CreateFileW', open_file: 'CreateFileW',
    write: 'WriteFile', flush: 'FlushFileBuffers', size: 'GetFileSizeEx', read: 'ReadFile',
    replace: 'SetFileInformationByHandle', delete: 'SetFileInformationByHandle', close: 'CloseHandle'
  }.freeze

  Node = Struct.new(:path, :kind, :attributes, :security, :data, :volume, :index, :target, :deleted, :links,
                    keyword_init: true)
  Handle = Struct.new(:id, :node, :opened_by, :purpose, :access, :share, :external, :closed, keyword_init: true)
  Volume = Struct.new(:serial, :file_system, :drive_type, keyword_init: true)

  # The access and share flags that WindowsNative passes to CreateFileW for each open. The share check
  # counts only read (FILE_TRAVERSE counts as read), write and delete access. So an open without them,
  # as for :probe, gets no share check.
  MODES = {
    open_directory: { access: %i[read], share: %i[read write] },
    create_file: { access: %i[write delete], share: [] },
    read: { access: %i[read], share: %i[read delete] },
    probe: { access: [], share: %i[read write delete] },
    delete: { access: %i[delete], share: %i[read write delete] }
  }.freeze

  # Parses the SDDL subset that the specs and the store use. Returns { owner:, control:, dacl: }.
  def self.parse_sddl(sddl)
    match = /\AO:(?<owner>[^:()]+?)(?:G:[^:()]+?)?D:(?<flags>[A-Z]*)(?<aces>(?:\([^()]*\))*)\z/.match(sddl)
    raise ArgumentError, "Unsupported SDDL: #{sddl}" unless match

    control = SE_SELF_RELATIVE | SE_DACL_PRESENT
    control |= SE_DACL_PROTECTED if match[:flags].include?('P')
    control |= SE_DACL_AUTO_INHERITED if match[:flags].include?('AI')
    aces = match[:aces].scan(/\(([^()]*)\)/).map { |(text)| parse_ace(text) }
    { owner: parse_sid(match[:owner]), control: control, dacl: aces }
  end

  def self.parse_ace(text)
    type, flags, rights, object, inherited, sid = text.split(';', -1)
    supported = ACE_TYPES.key?(type) && sid && object.empty? && inherited.empty?
    raise ArgumentError, "Unsupported ACE: #{text}" unless supported

    Ace.new(type: ACE_TYPES.fetch(type), flags: parse_codes(flags, ACE_FLAGS), mask: parse_rights(rights),
            sid: parse_sid(sid))
  end

  def self.parse_rights(text)
    return Integer(text, 16) if text.start_with?('0x')

    parse_codes(text, RIGHTS)
  end

  def self.parse_codes(text, table)
    raise ArgumentError, "Unsupported codes: #{text}" unless text.length.even?

    text.scan(/../).inject(0) { |value, code| value | table.fetch(code) }
  end

  def self.parse_sid(text)
    return SID_ALIASES.fetch(text) if SID_ALIASES.key?(text)
    raise ArgumentError, "Unsupported SID: #{text}" unless /\AS-1(-\d+)+\z/.match?(text)

    text
  end

  # Default security of the folders on the path to the local application data folder.
  # These values follow a default Windows 10/11 and Windows Server 2022/2025 install.
  # Change them here if a supported Windows version uses other defaults.
  def self.default_sddl(user_sid)
    {
      # C:\ allows Authenticated Users to create folders (LC = 0x4, this folder only) and gives
      # them inherit-only Modify (SD GX GW GR) on new children.
      root: 'O:TID:PAI(A;OICIIO;0xe0010000;;;AU)(A;;LC;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' \
            '(A;OICI;0x1200a9;;;BU)',
      users: 'O:SYD:PAI(A;OICIIO;GA;;;SY)(A;;FA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;BA)(A;;0x1200a9;;;BU)' \
             '(A;OICIIO;GXGR;;;BU)(A;;0x1200a9;;;WD)(A;OICIIO;GXGR;;;WD)',
      profile: "O:#{user_sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;#{user_sid})",
      inherited: "O:#{user_sid}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;#{user_sid})"
    }
  end

  attr_accessor :impersonating, :user_sid, :profile
  attr_reader :calls

  def initialize(user_sid: USER_SID, user_name: 'alice', drive: 'C:')
    @user_sid = user_sid
    @impersonating = false
    @nodes = {}
    @handles = []
    @next_id = 0
    @next_index = 100
    @calls = []
    @failures = Hash.new { |hash, key| hash[key] = [] }
    @hooks = Hash.new { |hash, key| hash[key] = [] }
    @overrides = {}
    @final_paths = {}
    @substs = {}
    @volumes = { drive.downcase => Volume.new(serial: 0x1A2B_3C4D, file_system: 'NTFS', drive_type: DRIVE_FIXED) }
    build_profile(drive, user_name)
  end

  # Builds C:\, C:\Users, the profile, AppData and AppData\Local with the default security.
  def build_profile(drive, user_name)
    sddl = self.class.default_sddl(user_sid)
    root = "#{drive}\\"
    @profile = "#{drive}\\Users\\#{user_name}"
    add_node(root, :directory, sddl[:root], attributes: DIRECTORY | 0x06) # hidden and system
    add_node("#{drive}\\Users", :directory, sddl[:users], attributes: DIRECTORY | 0x01) # read-only
    add_node(@profile, :directory, sddl[:profile])
    add_node("#{@profile}\\AppData", :directory, sddl[:inherited], attributes: DIRECTORY | 0x02) # hidden
    add_node(local_app_data_path, :directory, sddl[:inherited])
  end

  # The local application data folder in the current profile, where the store puts its folder.
  def local_app_data_path
    "#{@profile.to_s.chomp('\\')}\\AppData\\Local"
  end

  # Native API

  def impersonating?
    call(:impersonating?) { @impersonating }
  end

  def process_user_sid
    call(:process_user_sid) { @user_sid }
  end

  def profile_directory
    call(:profile_directory) { @profile }
  end

  def drive_type(root)
    call(:drive_type, root) do
      volume = @volumes[drive_of(resolve_path(root))]
      volume ? volume.drive_type : 1 # DRIVE_NO_ROOT_DIR
    end
  end

  def open_directory(path)
    call(:open_directory, path) do
      new_handle(lookup!(path, 'CreateFileW'), :open_directory, MODES.fetch(:open_directory))
    end
  end

  def create_directory(path, sddl)
    call(:create_directory, path, sddl) do
      if node_at(path)
        false
      else
        parent!(path, 'CreateDirectoryW')
        add_node(real_path(path), :directory, sddl)
        true
      end
    end
  end

  def attributes(handle)
    call(:attributes, handle) { open!(handle).node.attributes }
  end

  def file_id(handle)
    call(:file_id, handle) do
      node = open!(handle).node
      { volume: node.volume, index: node.index, links: node.links }
    end
  end

  def final_path(handle)
    call(:final_path, handle) do
      node = open!(handle).node
      @final_paths.fetch(key(node.path), node.path)
    end
  end

  def file_system_name(handle)
    call(:file_system_name, handle) { @volumes.fetch(drive_of(open!(handle).node.path)).file_system }
  end

  def security(handle)
    call(:security, handle) { copy_security(open!(handle).node.security) }
  end

  def create_file(path, sddl)
    call(:create_file, path, sddl) do
      raise NativeError.new('CreateFileW', ERROR_FILE_EXISTS) if node_at(path)

      parent!(path, 'CreateFileW')
      node = add_node(real_path(path), :file, sddl)
      new_handle(node, :create_file, MODES.fetch(:create_file))
    end
  end

  def open_file(path, purpose)
    call(:open_file, path, purpose) do
      raise ArgumentError, "Unknown purpose: #{purpose}" unless %i[read probe delete].include?(purpose)

      node = lookup!(path, 'CreateFileW')
      # CreateFileW without FILE_FLAG_BACKUP_SEMANTICS cannot open a folder.
      raise NativeError.new('CreateFileW', ERROR_ACCESS_DENIED) if node.kind == :directory

      new_handle(node, :open_file, MODES.fetch(purpose), purpose: purpose)
    end
  end

  def write(handle, bytes)
    call(:write, handle, bytes) do
      owned = open!(handle)
      raise NativeError.new('WriteFile', ERROR_ACCESS_DENIED) unless owned.opened_by == :create_file

      owned.node.data << bytes.b
      bytes.bytesize
    end
  end

  def flush(handle)
    call(:flush, handle) do
      open!(handle)
      true
    end
  end

  def size(handle)
    call(:size, handle) { open!(handle).node.data.bytesize }
  end

  def read(handle, size)
    call(:read, handle, size) { open!(handle).node.data.byteslice(0, size).b }
  end

  # Renames the file of handle to the full path target. The store must pass a full path in the same
  # folder. The fake rejects a bare name and a target in another folder, so a spec finds that mistake.
  def replace(handle, target)
    call(:replace, handle, target) do
      node = open!(handle).node
      raise NativeError.new('SetFileInformationByHandle', ERROR_ACCESS_DENIED) if node.deleted
      unless target.to_s.match?(/\A[A-Za-z]:\\/)
        raise NativeError.new('SetFileInformationByHandle', ERROR_INVALID_PARAMETER)
      end

      target_path = real_path(target)
      raise ArgumentError, "Replace target #{target} is not in the folder of #{node.path}" \
        unless key(parent_path(target_path)) == key(parent_path(node.path))

      check_share!(node, 'SetFileInformationByHandle', except: handle)
      existing = @nodes[key(target_path)]
      if existing
        raise NativeError.new('SetFileInformationByHandle', ERROR_ACCESS_DENIED) if existing.kind == :directory

        check_share!(existing, 'SetFileInformationByHandle')
        unlink(existing, target_path)
      end
      @nodes.delete(key(node.path))
      node.path = target_path
      @nodes[key(target_path)] = node
      true
    end
  end

  def delete(handle)
    call(:delete, handle) do
      node = open!(handle).node
      unless node.deleted
        check_share!(node, 'SetFileInformationByHandle', except: handle)
        unlink(node)
      end
      true
    end
  end

  def close(handle)
    @calls << [:close, handle.is_a?(Handle) ? handle.node.path : nil]
    handle.closed = true if handle.is_a?(Handle)
    nil
  end

  # Test helpers

  # Adds a folder with the given SDDL. The default SDDL inherits from the profile.
  def make_directory(path, sddl = nil)
    add_node(path, :directory, sddl || self.class.default_sddl(user_sid)[:inherited])
  end

  # Adds a private file as the store would write it.
  def make_file(path, data = ''.b, sddl: "O:#{user_sid}D:P(A;;FA;;;#{user_sid})(A;;FA;;;SY)")
    node = add_node(path, :file, sddl)
    node.data = data.b.dup
    node
  end

  # Adds a second name for the file at existing, as CreateHardLinkW does. Both names share the data
  # and the security descriptor.
  def make_hard_link(path, existing)
    node = node!(existing)
    raise ArgumentError, 'A hard link needs a file' unless node.kind == :file

    @nodes[key(path)] = node
    node.links += 1
    node
  end

  # Adds a symbolic link. The store must never follow it.
  def make_link(path, target, directory: false)
    remove_path(path) if node_at(path)
    attributes = REPARSE_POINT | (directory ? DIRECTORY : ARCHIVE)
    add_node(path, :link, self.class.default_sddl(user_sid)[:inherited], attributes: attributes, target: target)
  end

  # Turns an existing folder into a junction. Paths below it still resolve, as they do through a real
  # junction to a folder with the same contents.
  def make_junction(path)
    node!(path).attributes |= REPARSE_POINT
  end

  def set_security(path, sddl)
    node!(path).security = self.class.parse_sddl(sddl)
  end

  # Sets the raw security Hash, for example a NULL DACL ({ dacl: nil }) or an unknown ACE type.
  def set_raw_security(path, security)
    node!(path).security = security
  end

  def set_attributes(path, attributes)
    node!(path).attributes = attributes
  end

  def set_volume(path, serial)
    node!(path).volume = serial
  end

  def set_volume_info(drive, file_system: nil, drive_type: nil)
    volume = @volumes.fetch(drive.downcase)
    volume.file_system = file_system if file_system
    volume.drive_type = drive_type if drive_type
  end

  # Makes final_path return value for the object at path.
  def override_final_path(path, value)
    @final_paths[key(path)] = value
  end

  # Maps drive (for example 'S:') to target, as the SUBST command does. final_path shows the target.
  def subst(drive, target)
    @substs[drive.downcase] = target
  end

  # Opens a handle for read access as another process would. It does not count in open_handle_count.
  def hold_open(path, share_delete: true)
    share = share_delete ? %i[read write delete] : %i[read write]
    new_handle(node!(path), :external, { access: %i[read], share: share }, external: true)
  end

  # Renames or removes an object as another process would. Fails while a handle pins the object.
  def rename_path(from, to)
    node = node!(from)
    check_share!(node, 'MoveFileExW')
    old_key = key(node.path)
    @nodes.keys.select { |k| k == old_key || k.start_with?("#{old_key}\\") }.each do |k|
      moved = @nodes.delete(k)
      moved.path = to + moved.path[node.path.length..]
      @nodes[key(moved.path)] = moved
    end
  end

  def remove_path(path)
    node = node!(path)
    check_share!(node, 'DeleteFileW')
    unlink(node)
  end

  # Makes the next call (or every call) of method raise NativeError with code, or error.
  # With after: true, the method runs first and then raises.
  def fail_call(method, code = ERROR_ACCESS_DENIED, times: 1, after: false, error: nil)
    @failures[method] << { code: code, times: times, after: after, error: error }
  end

  # Runs block before or after each call of method. The block gets the fake and the arguments,
  # and after: true also passes the result last.
  def before_call(method, &block)
    @hooks[[:before, method]] << block
  end

  def after_call(method, &block)
    @hooks[[:after, method]] << block
  end

  # Replaces the result of method with the result of block (the block gets the arguments).
  def override(method, &block)
    @overrides[method] = block
  end

  def call_names
    @calls.map(&:first)
  end

  def calls_to(method)
    @calls.select { |name, *| name == method }
  end

  def open_handles
    @handles.reject { |handle| handle.closed || handle.external }
  end

  def open_handle_count
    open_handles.size
  end

  # Paths that open handles from open_directory pin at this moment.
  def pinned_paths
    open_handles.select { |handle| handle.opened_by == :open_directory }.map { |handle| handle.node.path }
  end

  def exist?(path)
    !node_at(path).nil?
  end

  def node(path)
    node_at(path)
  end

  def file_data(path)
    node!(path).data
  end

  def children(path)
    prefix = "#{key(path)}\\"
    @nodes.values.select { |n| key(n.path).start_with?(prefix) && !key(n.path)[prefix.length..].include?('\\') }
          .map { |n| n.path[(path.length + 1)..] }
  end

  def entry_directory
    "#{local_app_data_path}\\ksm-ruby-cache"
  end

  def entry_path
    "#{entry_directory}\\ksm_cache.bin"
  end

  private

  def call(method, *args)
    @calls << [method, *args.map { |arg| arg.is_a?(Handle) ? arg.node.path : arg }]
    @hooks[[:before, method]].each { |hook| hook.call(self, *args) }
    raise_failure(method, after: false)
    result = @overrides.key?(method) ? @overrides[method].call(*args) : yield
    raise_failure(method, after: true)
    @hooks[[:after, method]].each { |hook| hook.call(self, *args, result) }
    result
  end

  def raise_failure(method, after:)
    failure = @failures[method].find { |item| item[:after] == after }
    return unless failure

    @failures[method].delete(failure) if failure[:times] != :always && (failure[:times] -= 1) <= 0
    raise failure[:error] if failure[:error]

    raise NativeError.new(FUNCTIONS.fetch(method), failure[:code])
  end

  # mode is { access:, share: }, as in MODES.
  def new_handle(node, method, mode, purpose: nil, external: false)
    check_open!(node, mode)
    @next_id += 1
    handle = Handle.new(id: @next_id, node: node, opened_by: method, purpose: purpose, access: mode[:access],
                        share: mode[:share], external: external, closed: false)
    @handles << handle
    handle
  end

  # The CreateFileW share rule, in both directions. Each open handle must share the access that the new
  # open asks for, and the new open must share the access of each open handle.
  def check_open!(node, mode)
    return if mode[:access].empty?

    blocked = @handles.any? { |handle| !handle.closed && handle.node.equal?(node) && conflict?(handle, mode) }
    raise NativeError.new('CreateFileW', ERROR_SHARING_VIOLATION) if blocked
  end

  def conflict?(handle, mode)
    return false if handle.access.empty?

    (mode[:access] - handle.share).any? || (handle.access - mode[:share]).any?
  end

  def open!(handle)
    raise NativeError.new('CloseHandle', 6) unless handle.is_a?(Handle) && !handle.closed # ERROR_INVALID_HANDLE

    handle
  end

  # Fails when an open handle that does not share delete access refers to node.
  def check_share!(node, function, except: nil)
    blocked = @handles.any? do |handle|
      !handle.equal?(except) && !handle.closed && handle.node.equal?(node) && !handle.share.include?(:delete)
    end
    raise NativeError.new(function, ERROR_SHARING_VIOLATION) if blocked
  end

  def add_node(path, kind, sddl, attributes: nil, target: nil)
    @next_index += 1
    attributes ||= kind == :directory ? DIRECTORY : ARCHIVE
    node = Node.new(path: path, kind: kind, attributes: attributes, security: self.class.parse_sddl(sddl),
                    data: ''.b, volume: @volumes.fetch(drive_of(path)).serial, index: @next_index,
                    target: target, deleted: false, links: 1)
    @nodes[key(path)] = node
  end

  # Removes the name path of node. The object goes away when its last name goes.
  def unlink(node, path = node.path)
    @nodes.delete(key(path))
    node.links -= 1
    node.deleted = true if node.links <= 0
  end

  def copy_security(security)
    dacl = security[:dacl]&.map { |ace| Ace.new(**ace.to_h) }
    security.merge(dacl: dacl)
  end

  def key(path)
    path = path.to_s
    path = path.chomp('\\') if path.length > 3
    path.downcase
  end

  def drive_of(path)
    path.to_s[0, 2].downcase
  end

  def parent_path(path)
    index = path.rindex('\\')
    index == 2 ? path[0, 3] : path[0, index]
  end

  # Replaces a SUBST drive with its target.
  def resolve_path(path)
    path = path.to_s
    target = @substs[drive_of(path)]
    return path unless target

    rest = path[3..].to_s
    rest.empty? ? target : "#{target}\\#{rest}"
  end

  # Resolves path. Links in the middle of the path are followed; the last component is not.
  def real_path(path)
    path = resolve_path(path)
    return path if path.length <= 3

    parts = path[3..].split('\\')
    current = path[0, 3]
    parts.each_with_index do |part, index|
      current = current.length == 3 ? "#{current}#{part}" : "#{current}\\#{part}"
      node = @nodes[key(current)]
      current = real_path(node.target) if node&.kind == :link && index < parts.size - 1
    end
    current
  end

  def node_at(path)
    return nil if path.to_s.include?('/')

    @nodes[key(real_path(path))]
  end

  def node!(path)
    node_at(path) || raise(ArgumentError, "No fake object at #{path}")
  end

  def lookup!(path, function)
    node = node_at(path)
    return node if node

    parent = parent_path(real_path(path))
    code = @nodes[key(parent)] ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND
    raise NativeError.new(function, code)
  end

  def parent!(path, function)
    parent = parent_path(real_path(path))
    raise NativeError.new(function, ERROR_PATH_NOT_FOUND) unless @nodes[key(parent)]&.kind == :directory
  end
end
