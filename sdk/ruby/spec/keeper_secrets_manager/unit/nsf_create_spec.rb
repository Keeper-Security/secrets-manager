# frozen_string_literal: true

require 'spec_helper'

# A record in an NSF (Keeper Drive) folder reaches the server with its record key wrapped by the key of the
# folder that holds the record (AES-GCM, 60 bytes), no owner-key copy and no folderKey, and record data of at
# least 412 encrypted bytes. The specs read these values from the request the SDK builds.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:app_key) { crypto.generate_encryption_key_bytes }
  let(:nsf_key) { crypto.generate_encryption_key_bytes }
  let(:target_key) { crypto.generate_encryption_key_bytes }
  let(:owner_keys) { crypto.generate_ecc_keys }
  let(:log) { [] }
  let(:nsf_uid) { 'nsfFolder___________AA' }
  let(:target_uid) { 'nsfTarget___________A' }
  let(:classic_uid) { 'classicFolder________A' }
  let(:record) { { 'type' => 'login', 'title' => 'New Drive record', 'fields' => [] } }

  let(:config) do
    cfg = KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
    cfg.save_bytes(KeeperSecretsManager::ConfigKeys::KEY_OWNER_PUBLIC_KEY, owner_keys[:public_key_bytes])
    cfg
  end

  def nsf(uid, key)
    nsf_folder_entry(uid, app_key: app_key, name: 'Drive', folder_key: key, record_uid: "rec#{uid}"[0, 22])
  end

  def responses(secret_folders)
    classic = nsf_get_folders_root(classic_uid, app_key: app_key, name: 'Classic')
    { 'get_folders' => { 'folders' => [classic] }, 'get_secret' => { 'folders' => secret_folders },
      'create_secret' => nil }
  end

  # Answers every request at post_query and logs [path, payload hash]. The responses are the decrypted bodies.
  def manager_for(secret_folders)
    manager = described_class.new(config: config, logger: Logger.new(StringIO.new))
    allow(manager).to receive(:post_query) do |path, payload, *_rest|
      log << [path, JSON.parse(JSON.generate(payload.to_h))]
      JSON.generate(responses(secret_folders)[path] || {})
    end
    manager
  end

  def sent
    log.last.last
  end

  def decode(field)
    KeeperSecretsManager::Utils.base64_to_bytes(sent[field])
  end

  it 'wraps the record key of an NSF record with the folder key and sends no other copy of it' do
    config.delete(KeeperSecretsManager::ConfigKeys::KEY_OWNER_PUBLIC_KEY)

    manager_for([nsf(nsf_uid, nsf_key)]).create_secret(record, nsf_uid)

    expect(log.map(&:first)).to eq(%w[get_folders get_secret create_secret])
    expect(log[1].last['requestedFolders']).to eq([nsf_uid])
    expect(log[1].last['requestedRecords']).to be_nil
    expect(sent['folderUid']).to eq(nsf_uid)
    expect(sent).not_to have_key('folderKey')
    expect(decode('recordKey').bytesize).to eq(60)
    record_key = crypto.decrypt_aes_gcm(decode('recordKey'), nsf_key)
    expect(decode('data').bytesize).to be >= 412
    expect(JSON.parse(crypto.decrypt_aes_gcm(decode('data'), record_key))['title']).to eq('New Drive record')
    expect(JSON.generate(sent)).not_to include(Base64.strict_encode64(record_key))
  end

  it 'wraps the record key with the key of the target NSF folder when a subfolder is given' do
    options = KeeperSecretsManager::Dto::CreateOptions.new(folder_uid: nsf_uid, subfolder_uid: target_uid)

    manager_for([nsf(nsf_uid, nsf_key), nsf(target_uid, target_key)]).create_secret_with_options(options, record)

    expect(log[1].last['requestedFolders']).to eq([nsf_uid, target_uid])
    expect([sent['folderUid'], sent['subFolderUid']]).to eq([nsf_uid, target_uid])
    expect(crypto.decrypt_aes_gcm(decode('recordKey'), target_key).bytesize).to eq(32)
    expect { crypto.decrypt_aes_gcm(decode('recordKey'), nsf_key) }.to raise_error(StandardError)
  end

  it 'sends an unfiltered lookup when a custom post function is set, as get_secrets does' do
    post = nsf_routed_post(responses([nsf(nsf_uid, nsf_key)]), log)
    manager = described_class.new(config: config, custom_post_function: post, logger: Logger.new(StringIO.new))
    allow(manager).to receive(:post_query).and_wrap_original do |original, path, payload, *rest|
      next original.call(path, payload, *rest) unless path == 'create_secret'

      log << [path, JSON.parse(JSON.generate(payload.to_h))]
      ''
    end

    manager.create_secret(record, nsf_uid)

    expect(log[1].last['requestedFolders']).to be_nil
    expect(decode('recordKey').bytesize).to eq(60)
  end

  it 'keeps the classic path and sends no get_secret request for a folder that get_folders lists' do
    manager_for([]).create_secret(record, classic_uid)

    expect(log.map(&:first)).to eq(%w[get_folders create_secret])
    expect(sent).to have_key('folderKey')
    expect(decode('recordKey').bytesize).not_to eq(60)
  end

  it 'raises the not found error and sends no create request when only a legacy entry has the folder UID' do
    legacy = nsf_folder_entry(nsf_uid, app_key: app_key, record_uid: 'legacyRecord_______AA')
    manager = manager_for([legacy])

    expect { manager.create_secret(record, nsf_uid) }.to raise_error(KeeperSecretsManager::Error, /not found/)
    expect(log.map(&:first)).to eq(%w[get_folders get_secret])
  end

  describe 'Utils.pad_aes_gcm' do
    it 'pads JSON with spaces to at least 384 bytes and to a multiple of 16' do
      short = KeeperSecretsManager::Utils.pad_aes_gcm('{"a":1}')
      long = KeeperSecretsManager::Utils.pad_aes_gcm("{\"a\":\"#{'x' * 400}\"}")

      expect([short.bytesize, long.bytesize]).to eq([384, 416])
      expect(JSON.parse(short)).to eq('a' => 1)
      expect(JSON.parse(long)['a']).to eq('x' * 400)
    end
  end
end
