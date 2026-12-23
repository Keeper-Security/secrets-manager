require 'spec_helper'

RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:utils) { KeeperSecretsManager::Utils }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:log) { StringIO.new }
  let(:sentinel) { 'SENTINELdecryptedtext' }
  let(:sm) do
    config = KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
    described_class.new(config: config, logger: Logger.new(log), log_level: Logger::DEBUG)
  end

  def reply(body)
    allow(sm).to receive(:post_query).and_return(JSON.generate(body))
  end

  def b64(bytes)
    utils.bytes_to_base64(bytes)
  end

  # A record whose data decrypts to `text` (valid JSON when text is nil).
  def record_wrapped_by(wrap_key, uid, text: nil, files: nil)
    record_key = SecureRandom.random_bytes(32)
    text ||= JSON.generate('title' => 't', 'type' => 'login', 'fields' => [])
    rec = {
      'recordUid' => uid,
      'recordKey' => b64(crypto.encrypt_aes_gcm(record_key, wrap_key)),
      'data' => b64(crypto.encrypt_aes_gcm(text, record_key))
    }
    rec['files'] = files.call(record_key) if files
    rec
  end

  def root_folder(uid, folder_key, data_text: nil, records: [])
    folder = {
      'folderUid' => uid,
      'folderKey' => b64(crypto.encrypt_aes_gcm(folder_key, app_key)),
      'records' => records
    }
    folder['data'] = b64(crypto.encrypt_aes_cbc(data_text, folder_key)) if data_text
    folder
  end

  def expect_log_names(uid)
    expect(log.string).to include(uid)
    expect(log.string).to include('JSON::ParserError')
    expect(log.string).not_to include(sentinel)
  end

  it 'logs the record UID and exception class, not the text, when record data is not JSON' do
    reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000001', text: sentinel)], 'folders' => [])

    sm.get_secrets

    expect_log_names('RecordUid000000000001')
  end

  it 'logs the file UID and exception class, not the text, when file metadata is not JSON' do
    files = lambda do |record_key|
      file_key = SecureRandom.random_bytes(32)
      [{
        'fileUid' => 'FileUid0000000000001',
        'fileKey' => b64(crypto.encrypt_aes_gcm(file_key, record_key)),
        'data' => b64(crypto.encrypt_aes_gcm(sentinel, file_key))
      }]
    end
    reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000002', files: files)], 'folders' => [])

    sm.get_secrets

    expect_log_names('FileUid0000000000001')
  end

  it 'logs the folder UID and exception class, not the text, when folder data is not JSON in get_secrets' do
    folder_key = SecureRandom.random_bytes(32)
    reply('records' => [], 'folders' => [root_folder('FolderUid00000000001', folder_key, data_text: sentinel)])

    sm.get_secrets

    expect_log_names('FolderUid00000000001')
  end

  it 'logs the record UID and exception class, not the text, when a record in a folder is not JSON' do
    folder_key = SecureRandom.random_bytes(32)
    bad = record_wrapped_by(folder_key, 'RecordUid000000000003', text: sentinel)
    reply('records' => [], 'folders' => [root_folder('FolderUid00000000002', folder_key, records: [bad])])

    sm.get_secrets

    expect_log_names('RecordUid000000000003')
  end

  it 'logs the folder UID and exception class, not the text, when folder data is not JSON in get_folders' do
    folder_key = SecureRandom.random_bytes(32)
    reply('folders' => [root_folder('FolderUid00000000003', folder_key, data_text: sentinel)])

    sm.get_folders

    expect_log_names('FolderUid00000000003')
  end
end
