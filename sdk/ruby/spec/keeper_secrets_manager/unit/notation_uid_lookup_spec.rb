require 'spec_helper'

RSpec.describe 'Notation record lookup by UID' do
  def uid_of(byte)
    KeeperSecretsManager::Utils.bytes_to_url_safe_str(byte.chr * 16)
  end

  def record(uid, title, password)
    KeeperSecretsManager::Dto::KeeperRecord.new(
      'recordUid' => uid, 'title' => title, 'type' => 'login',
      'fields' => [{ 'type' => 'password', 'value' => [password] }], 'custom' => []
    )
  end

  # Acts like the server: a UID query returns only the records with a requested UID,
  # and a query with no UIDs returns every record shared to the application.
  # Each call adds its UID list (nil for no UIDs) to calls.
  def serve(secrets_manager, records, calls = [])
    allow(secrets_manager).to receive(:get_secrets) do |*args|
      uids = args.first
      calls << uids
      uids.nil? || uids.empty? ? records : records.select { |r| uids.include?(r.uid) }
    end
    calls
  end

  let(:target_uid) { uid_of(0x11) }
  let(:real_record) { record(target_uid, 'Real Record', 'real-value') }
  let(:title_copy) { record(uid_of(0x22), target_uid, 'copy-value') }
  let(:notation) { "keeper://#{target_uid}/field/password" }

  it 'uses a token that is a valid record UID' do
    expect(KeeperSecretsManager::Utils.valid_uid?(target_uid)).to be true
  end

  describe KeeperSecretsManager::Notation::Parser do
    let(:secrets_manager) { double('SecretsManager') }
    let(:parser) { described_class.new(secrets_manager) }

    it 'uses the record with the UID when another record has the UID as its title' do
      serve(secrets_manager, [real_record, title_copy])

      expect(parser.parse(notation)).to eq('real-value')
      expect(parser.get_notation_results(notation)).to eq(['real-value'])
    end

    it 'raises when no record has the UID, even if a record has the UID as its title' do
      serve(secrets_manager, [title_copy])

      expect { parser.parse(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
      expect { parser.get_notation_results(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
      expect { parser.get_value(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
    end

    it 'does not request all records when no record has the UID' do
      calls = serve(secrets_manager, [title_copy])

      expect { parser.parse(notation) }.to raise_error(KeeperSecretsManager::NotationError)
      expect { parser.get_notation_results(notation) }.to raise_error(KeeperSecretsManager::NotationError)
      expect(calls).to eq([[target_uid], [target_uid]])
    end

    it 'does not use a record from the UID query that has a different UID' do
      other = record(uid_of(0x33), 'Other', 'other-value')
      allow(secrets_manager).to receive(:get_secrets).and_return([other])

      expect { parser.parse(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
      expect { parser.get_notation_results(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
    end

    it 'uses one record when the UID query returns two copies of it' do
      serve(secrets_manager, [real_record, real_record])

      expect(parser.parse(notation)).to eq('real-value')
      expect(parser.get_notation_results(notation)).to eq(['real-value'])
    end

    it 'finds a title when the UID query returns records with other UIDs' do
      titled = record(uid_of(0x44), 'Shared Title', 'title-value')
      other = record(uid_of(0x55), 'Other', 'other-value')
      allow(secrets_manager).to receive(:get_secrets).and_return([titled, other])

      expect(parser.parse('keeper://Shared Title/field/password')).to eq('title-value')
      expect(parser.get_notation_results('keeper://Shared Title/field/password')).to eq(['title-value'])
    end

    it 'finds a 22-character title that is not a valid record UID' do
      title = 'ProductionDatabaseKey1'
      serve(secrets_manager, [record(uid_of(0x66), title, 'title-value')])

      expect(title.length).to eq(22)
      expect(KeeperSecretsManager::Utils.valid_uid?(title)).to be false
      expect(parser.parse("keeper://#{title}/field/password")).to eq('title-value')
      expect(parser.get_notation_results("keeper://#{title}/field/password")).to eq(['title-value'])
    end
  end

  describe 'SecretsManager notation methods' do
    let(:storage) do
      KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })
    end
    let(:secrets_manager) { KeeperSecretsManager.new(config: storage, logger: Logger.new(nil)) }

    it 'returns the value of the record with the UID' do
      serve(secrets_manager, [real_record, title_copy])

      expect(secrets_manager.get_notation(notation)).to eq('real-value')
      expect(secrets_manager.get_notation_results(notation)).to eq(['real-value'])
      expect(secrets_manager.try_get_notation(notation)).to eq(['real-value'])
      expect(secrets_manager.try_get_notation_results(notation)).to eq(['real-value'])
    end

    it 'returns no value when no record has the UID' do
      serve(secrets_manager, [title_copy])

      expect { secrets_manager.get_notation(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
      expect { secrets_manager.get_notation_results(notation) }
        .to raise_error(KeeperSecretsManager::NotationError, /No records match/)
      expect(secrets_manager.try_get_notation(notation)).to eq([])
      expect(secrets_manager.try_get_notation_results(notation)).to eq([])
    end
  end
end
