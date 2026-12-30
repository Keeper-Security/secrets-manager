# frozen_string_literal: true

require 'spec_helper'

RSpec.describe KeeperSecretsManager::Cache::WindowsSecurity do
  let(:user_sid) { 'S-1-5-21-1004336348-1177238915-682003330-1001' }
  let(:other_sid) { 'S-1-5-21-1004336348-1177238915-682003330-1002' }

  def hex(text)
    [text.delete(' ')].pack('H*')
  end

  def sid_bytes(authority, *sub_authorities)
    [1, sub_authorities.size].pack('CC') + [authority].pack('Q>').byteslice(2, 6) + sub_authorities.pack('V*')
  end

  def ace_bytes(type, flags, mask, body)
    [type, flags, 8 + body.bytesize].pack('CCv') + [mask].pack('V') + body
  end

  def acl_bytes(*aces, size: nil, count: nil)
    body = aces.join
    [2, 0, size || (8 + body.bytesize), count || aces.size, 0].pack('CCvvv') + body
  end

  def ace(type: 0x00, flags: 0, mask: 0x001F_01FF, sid: user_sid)
    described_class::Ace.new(type: type, flags: flags, mask: mask, sid: sid)
  end

  describe '.sid_to_string' do
    it 'converts the LocalSystem SID' do
      expect(described_class.sid_to_string(hex('01 01 00 00 00 00 00 05 12 00 00 00'))).to eq('S-1-5-18')
    end

    it 'converts a domain account SID' do
      bytes = hex('01 05 00 00 00 00 00 05 15 00 00 00 dc f4 dc 3b 83 3d 2b 46 82 8b a6 28 e9 03 00 00')

      expect(described_class.sid_to_string(bytes)).to eq(user_sid)
    end

    it 'converts sub-authorities above 2**31 as unsigned values' do
      bytes = hex('01 04 00 00 00 00 00 0c 01 00 00 00 01 bb ee a0 02 5e d0 b2 03 28 6b ee')

      expect(described_class.sid_to_string(bytes)).to eq('S-1-12-1-2700000001-3000000002-4000000003')
    end

    it 'converts a SID with 15 sub-authorities' do
      bytes = sid_bytes(5, *1..15)

      expect(bytes.bytesize).to eq(68)
      expect(described_class.sid_to_string(bytes)).to eq("S-1-5-#{(1..15).to_a.join('-')}")
    end

    it 'converts a SID without sub-authorities' do
      expect(described_class.sid_to_string(sid_bytes(1))).to eq('S-1-1')
    end

    it 'writes an identifier authority of 2**32 or more in hexadecimal' do
      expect(described_class.sid_to_string(sid_bytes(2**40, 7))).to eq('S-1-0x010000000000-7')
    end

    it 'returns a string for a SID in a frozen or text string' do
      bytes = hex('01 01 00 00 00 00 00 05 12 00 00 00').force_encoding('UTF-8').freeze

      expect(described_class.sid_to_string(bytes)).to eq('S-1-5-18')
    end

    {
      'fewer than 8 bytes' => '01 01 00 00 00 00 00',
      'a missing sub-authority' => '01 02 00 00 00 00 00 05 12 00 00 00',
      'a short sub-authority' => '01 01 00 00 00 00 00 05 12 00 00',
      'extra bytes after the SID' => '01 01 00 00 00 00 00 05 12 00 00 00 00',
      'revision 2' => '02 01 00 00 00 00 00 05 12 00 00 00'
    }.each do |name, bytes|
      it "rejects a SID with #{name}" do
        expect { described_class.sid_to_string(hex(bytes)) }.to raise_error(ArgumentError)
      end
    end

    it 'rejects a SID with 16 sub-authorities' do
      expect { described_class.sid_to_string(sid_bytes(5, *1..16)) }.to raise_error(ArgumentError)
    end

    it 'rejects nil' do
      expect { described_class.sid_to_string(nil) }.to raise_error(ArgumentError)
    end
  end

  describe '.parse_acl' do
    let(:system_sid) { hex('01 01 00 00 00 00 00 05 12 00 00 00') }
    let(:user_sid_bytes) { sid_bytes(5, 21, 1_004_336_348, 1_177_238_915, 682_003_330, 1001) }
    let(:object_guid) { "\x11".b * 16 }
    let(:inherited_guid) { "\x22".b * 16 }

    it 'parses an empty ACL' do
      expect(described_class.parse_acl(acl_bytes)).to eq([])
    end

    it 'parses allow and deny ACEs with their flags and masks' do
      acl = acl_bytes(ace_bytes(0x00, 0x13, 0x001F_01FF, system_sid),
                      ace_bytes(0x01, 0x00, 0x0001_0000, user_sid_bytes))

      expect(described_class.parse_acl(acl)).to eq(
        [ace(type: 0x00, flags: 0x13, mask: 0x001F_01FF, sid: 'S-1-5-18'),
         ace(type: 0x01, flags: 0x00, mask: 0x0001_0000, sid: user_sid)]
      )
    end

    it 'parses an object ACE without GUIDs' do
      acl = acl_bytes(ace_bytes(0x05, 0x02, 0x0004_0000, [0].pack('V') + system_sid))

      expect(described_class.parse_acl(acl)).to eq([ace(type: 0x05, flags: 0x02, mask: 0x0004_0000, sid: 'S-1-5-18')])
    end

    it 'parses an object ACE with an object type GUID' do
      acl = acl_bytes(ace_bytes(0x05, 0x00, 0x10, [1].pack('V') + object_guid + user_sid_bytes))

      expect(described_class.parse_acl(acl).first.sid).to eq(user_sid)
    end

    it 'parses an object ACE with an inherited object type GUID only' do
      acl = acl_bytes(ace_bytes(0x06, 0x00, 0x10, [2].pack('V') + inherited_guid + user_sid_bytes))

      expect(described_class.parse_acl(acl).first).to eq(ace(type: 0x06, mask: 0x10, sid: user_sid))
    end

    it 'parses an object ACE with both GUIDs' do
      acl = acl_bytes(ace_bytes(0x0B, 0x00, 0x10, [3].pack('V') + object_guid + inherited_guid + system_sid))

      expect(described_class.parse_acl(acl).first).to eq(ace(type: 0x0B, mask: 0x10, sid: 'S-1-5-18'))
    end

    it 'parses a callback ACE with application data after the SID' do
      acl = acl_bytes(ace_bytes(0x09, 0x00, 0x001F_01FF, user_sid_bytes + "artx\x00\x01\x02\x03".b))

      expect(described_class.parse_acl(acl)).to eq([ace(type: 0x09, sid: user_sid)])
    end

    it 'parses the ACE that follows a callback ACE' do
      acl = acl_bytes(ace_bytes(0x0A, 0x00, 0x1, user_sid_bytes + "\x01\x02\x03\x04".b),
                      ace_bytes(0x00, 0x00, 0x2, system_sid))

      expect(described_class.parse_acl(acl).map(&:sid)).to eq([user_sid, 'S-1-5-18'])
    end

    it 'returns a nil SID for an ACE type that it does not know' do
      acl = acl_bytes(ace_bytes(0x11, 0x00, 0x1, system_sid), ace_bytes(0x00, 0x00, 0x2, system_sid))

      expect(described_class.parse_acl(acl)).to eq([ace(type: 0x11, mask: 0x1, sid: nil),
                                                    ace(type: 0x00, mask: 0x2, sid: 'S-1-5-18')])
    end

    it 'ignores bytes after the size in the ACL header' do
      acl = acl_bytes(ace_bytes(0x00, 0x00, 0x1, system_sid)) + "\xFF".b * 4

      expect(described_class.parse_acl(acl).size).to eq(1)
    end

    {
      'fewer than 8 bytes' => -> { "\x02\x00\x08\x00\x00\x00\x00".b },
      'a size below the header size' => -> { acl_bytes(size: 7) },
      'a size beyond the data' => -> { acl_bytes(size: 9) },
      'more ACEs than the data holds' => -> { acl_bytes(ace_bytes(0x00, 0, 1, system_sid), count: 2) },
      'an ACE size below 8' => -> { acl_bytes([0x00, 0, 4].pack('CCv') + [1].pack('V') + system_sid) },
      'an ACE beyond the ACL size' => -> { acl_bytes(ace_bytes(0x00, 0, 1, system_sid), size: 20) },
      'an ACE without room for its SID' => -> { acl_bytes(ace_bytes(0x00, 0, 1, ''.b)) },
      'a truncated SID' => -> { acl_bytes(ace_bytes(0x00, 0, 1, system_sid.byteslice(0, 10))) },
      'a SID count above 15' => -> { acl_bytes(ace_bytes(0x00, 0, 1, sid_bytes(5, *1..16))) },
      'an object ACE without object flags' => -> { acl_bytes(ace_bytes(0x05, 0, 1, "\x00\x00".b)) },
      'an object ACE without room for its GUID' => -> { acl_bytes(ace_bytes(0x05, 0, 1, [1].pack('V') + system_sid)) }
    }.each do |name, build|
      it "rejects an ACL with #{name}" do
        bytes = instance_exec(&build)

        expect { described_class.parse_acl(bytes) }.to raise_error(ArgumentError)
      end
    end
  end

  describe '.mapped_mask' do
    {
      'GENERIC_ALL' => [0x1000_0000, 0x001F_01FF],
      'GENERIC_WRITE' => [0x4000_0000, 0x0012_0116],
      'GENERIC_READ' => [0x8000_0000, 0x0012_0089],
      'GENERIC_EXECUTE' => [0x2000_0000, 0x0012_00A0],
      'GENERIC_READ and GENERIC_EXECUTE' => [0xA000_0000, 0x0012_00A9],
      'MAXIMUM_ALLOWED' => [0x0200_0000, 0x001F_01FF],
      'specific rights' => [0x0001_0040, 0x0001_0040],
      'GENERIC_WRITE and DELETE' => [0x4001_0000, 0x0013_0116]
    }.each do |name, (mask, expected)|
      it "maps #{name}" do
        expect(described_class.mapped_mask(mask)).to eq(expected)
      end
    end

    it 'keeps no generic bits' do
      expect(described_class.mapped_mask(0xF000_0000) & 0xF000_0000).to eq(0)
    end
  end

  describe '.directory_sddl and .file_sddl' do
    it 'builds a protected folder descriptor for the SDK identity and LocalSystem' do
      expect(described_class.directory_sddl(user_sid))
        .to eq("O:#{user_sid}D:P(A;OICI;FA;;;#{user_sid})(A;OICI;FA;;;SY)")
    end

    it 'builds a protected file descriptor for the SDK identity and LocalSystem' do
      expect(described_class.file_sddl(user_sid)).to eq("O:#{user_sid}D:P(A;;FA;;;#{user_sid})(A;;FA;;;SY)")
    end

    [nil, '', 'S-1', 'S-1-', 'WD', 's-1-5-18', 'S-1-5-18)(A;;FA;;;WD', "S-1-5-18\n", 'S-1-5--18', :'S-1-5-18']
      .each do |sid|
      it "rejects #{sid.inspect}" do
        expect { described_class.directory_sddl(sid) }.to raise_error(ArgumentError)
        expect { described_class.file_sddl(sid) }.to raise_error(ArgumentError)
      end
    end
  end

  describe '.private_descriptor?' do
    let(:protected_control) { 0x8000 | 0x0004 | 0x1000 }

    def descriptor(owner: user_sid, control: protected_control, dacl: nil)
      { owner: owner, control: control, dacl: dacl || [ace(flags: 0x03), ace(flags: 0x03, sid: 'S-1-5-18')] }
    end

    it 'accepts the descriptor of a new cache folder' do
      expect(described_class.private_descriptor?(descriptor, user_sid)).to be true
    end

    it 'accepts a DACL for the SDK identity only' do
      expect(described_class.private_descriptor?(descriptor(dacl: [ace]), user_sid)).to be true
    end

    it 'rejects a different owner' do
      expect(described_class.private_descriptor?(descriptor(owner: other_sid), user_sid)).to be false
      expect(described_class.private_descriptor?(descriptor(owner: 'S-1-5-32-544'), user_sid)).to be false
    end

    it 'rejects a DACL that is not protected' do
      expect(described_class.private_descriptor?(descriptor(control: 0x8004), user_sid)).to be false
    end

    it 'rejects a descriptor without a DACL present flag' do
      expect(described_class.private_descriptor?(descriptor(control: 0x9000), user_sid)).to be false
    end

    it 'rejects a NULL DACL' do
      expect(described_class.private_descriptor?({ owner: user_sid, control: protected_control, dacl: nil }, user_sid))
        .to be false
    end

    it 'rejects an empty DACL' do
      expect(described_class.private_descriptor?(descriptor(dacl: []), user_sid)).to be false
    end

    it 'rejects an entry for another account' do
      expect(described_class.private_descriptor?(descriptor(dacl: [ace, ace(sid: other_sid, mask: 0x0012_0089)]),
                                                 user_sid)).to be false
    end

    it 'rejects an inherited entry' do
      expect(described_class.private_descriptor?(descriptor(dacl: [ace(flags: 0x10)]), user_sid)).to be false
    end

    it 'rejects a deny entry' do
      expect(described_class.private_descriptor?(descriptor(dacl: [ace, ace(type: 0x01, sid: other_sid)]), user_sid))
        .to be false
    end

    it 'rejects an object or callback allow entry' do
      [0x05, 0x09].each do |type|
        expect(described_class.private_descriptor?(descriptor(dacl: [ace(type: type)]), user_sid)).to be false
      end
    end
  end

  describe '.component_problem' do
    def security(owner: 'S-1-5-18', dacl: [])
      { owner: owner, control: 0x8004, dacl: dacl }
    end

    def problem(*aces, owner: 'S-1-5-18')
      described_class.component_problem(security(owner: owner, dacl: aces), user_sid)
    end

    it 'accepts the trusted owners' do
      [user_sid, 'S-1-5-18', 'S-1-5-32-544', described_class::TRUSTED_INSTALLER_SID].each do |owner|
        expect(problem(owner: owner)).to be_nil
      end
    end

    it 'rejects another owner' do
      [other_sid, 'S-1-5-32-545', 'S-1-1-0', nil].each do |owner|
        expect(problem(owner: owner)).to eq(:component_owner)
      end
    end

    it 'rejects a NULL DACL' do
      expect(described_class.component_problem(security(dacl: nil), user_sid)).to eq(:component_dacl)
    end

    it 'accepts full control for trusted accounts' do
      expect(problem(ace(sid: user_sid), ace(sid: 'S-1-5-18'), ace(sid: 'S-1-5-32-544'),
                     ace(sid: described_class::TRUSTED_INSTALLER_SID))).to be_nil
    end

    it 'accepts read and execute and create folder rights for other accounts' do
      expect(problem(ace(sid: 'S-1-1-0', mask: 0x0012_00A9), ace(sid: 'S-1-5-11', mask: 0x4),
                     ace(sid: 'S-1-5-32-545', mask: 0xA000_0000))).to be_nil
    end

    %w[S-1-1-0 S-1-5-11 S-1-5-32-545 S-1-5-21-1004336348-1177238915-682003330-1002].each do |sid|
      {
        'Modify' => 0x0013_01BF, 'Full control' => 0x001F_01FF, 'DELETE' => 0x0001_0000,
        'FILE_DELETE_CHILD' => 0x40, 'WRITE_DAC' => 0x0004_0000, 'WRITE_OWNER' => 0x0008_0000,
        'GENERIC_ALL' => 0x1000_0000, 'MAXIMUM_ALLOWED' => 0x0200_0000
      }.each do |right, mask|
        it "rejects #{right} for #{sid}" do
          expect(problem(ace(sid: sid, mask: mask))).to eq(:component_rights)
        end
      end
    end

    it 'checks object and callback allow entries' do
      [0x05, 0x09, 0x0B].each do |type|
        expect(problem(ace(type: type, sid: 'S-1-1-0', mask: 0x0001_0000))).to eq(:component_rights)
      end
    end

    it 'ignores deny entries' do
      [0x01, 0x06, 0x0A, 0x0C].each do |type|
        expect(problem(ace(type: type, sid: 'S-1-1-0'))).to be_nil
      end
    end

    it 'does not let a deny entry hide a later allow entry' do
      expect(problem(ace(type: 0x01, sid: 'S-1-1-0'), ace(sid: 'S-1-1-0'))).to eq(:component_rights)
    end

    it 'ignores inherit-only allow entries' do
      expect(problem(ace(sid: 'S-1-5-11', flags: 0x0B, mask: 0x0013_01BF))).to be_nil
    end

    it 'checks an allow entry that also applies to children' do
      expect(problem(ace(sid: 'S-1-5-11', flags: 0x03, mask: 0x0013_01BF))).to eq(:component_rights)
    end

    it 'ignores CREATOR OWNER, CREATOR GROUP and OWNER RIGHTS entries' do
      expect(problem(ace(sid: 'S-1-3-0'), ace(sid: 'S-1-3-1'), ace(sid: 'S-1-3-4'))).to be_nil
    end

    it 'rejects an entry type that it does not know' do
      expect(problem(ace(type: 0x11, sid: nil, mask: 0x1))).to eq(:component_ace)
    end

    it 'rejects an unknown entry type even when it is inherit-only' do
      expect(problem(ace(type: 0x04, flags: 0x08, sid: nil))).to eq(:component_ace)
    end

    it 'rejects an allow entry without a SID' do
      expect(problem(ace(sid: nil, mask: 0x1))).to eq(:component_ace)
    end

    context 'with the root folder of a volume' do
      def root_problem(*aces, owner: 'S-1-5-18')
        described_class.component_problem(security(owner: owner, dacl: aces), user_sid, root: true)
      end

      it 'accepts DELETE and Modify for other accounts' do
        expect(root_problem(ace(sid: 'S-1-5-11', mask: 0x0013_01BF), ace(sid: 'S-1-1-0', mask: 0x0001_0000))).to be_nil
      end

      {
        'Full control' => 0x001F_01FF, 'FILE_DELETE_CHILD' => 0x40, 'WRITE_DAC' => 0x0004_0000,
        'WRITE_OWNER' => 0x0008_0000, 'GENERIC_ALL' => 0x1000_0000, 'MAXIMUM_ALLOWED' => 0x0200_0000
      }.each do |right, mask|
        it "rejects #{right} for another account" do
          expect(root_problem(ace(sid: 'S-1-5-11', mask: mask))).to eq(:component_rights)
        end
      end

      it 'keeps the owner, DACL and entry checks' do
        expect(root_problem(owner: other_sid)).to eq(:component_owner)
        expect(described_class.component_problem(security(dacl: nil), user_sid, root: true)).to eq(:component_dacl)
        expect(root_problem(ace(type: 0x11, sid: nil, mask: 0x1))).to eq(:component_ace)
      end

      it 'still rejects DELETE on a folder that is not a root' do
        expect(problem(ace(sid: 'S-1-1-0', mask: 0x0001_0000))).to eq(:component_rights)
      end
    end
  end
end
