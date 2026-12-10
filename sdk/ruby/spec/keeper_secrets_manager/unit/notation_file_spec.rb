require 'spec_helper'
require 'stringio'

# File notation on records built by decrypt_record (files are Hash objects)
RSpec.describe 'File notation on decrypted records' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:record_key) { SecureRandom.random_bytes(32) }
  let(:file_key) { SecureRandom.random_bytes(32) }
  let(:record_uid) { 'RecUidAAAAAAAAAAAAAAAA' }
  let(:file_uid) { 'FileUidBBBBBBBBBBBBBBB' }
  let(:log_io) { StringIO.new }
  let(:storage) do
    KeeperSecretsManager::Storage::InMemoryStorage.new({
      'hostname' => 'keepersecurity.com',
      'clientId' => Base64.strict_encode64('test-client'),
      'appKey' => Base64.strict_encode64(app_key)
    })
  end
  let(:sm) do
    KeeperSecretsManager.new(config: storage, logger: Logger.new(log_io), log_level: Logger::DEBUG)
  end

  def b64(bytes)
    Base64.strict_encode64(bytes)
  end

  let(:encrypted_record) do
    data = { 'title' => 'Rec', 'type' => 'login', 'fields' => [], 'custom' => [] }.to_json
    meta = { 'name' => 'a.txt', 'title' => 'A file', 'type' => 'text/plain', 'size' => 5 }.to_json
    {
      'recordUid' => record_uid,
      'recordKey' => b64(crypto.encrypt_aes_gcm(record_key, app_key)),
      'data' => b64(crypto.encrypt_aes_gcm(data, record_key)),
      'revision' => 1,
      'files' => [{
        'fileUid' => file_uid,
        'fileKey' => b64(crypto.encrypt_aes_gcm(file_key, record_key)),
        'url' => 'https://files.example.invalid/f?sig=secret-signature',
        'data' => b64(crypto.encrypt_aes_gcm(meta, file_key))
      }]
    }
  end

  let(:record) { sm.send(:decrypt_record, encrypted_record, app_key) }
  let(:parser) { KeeperSecretsManager::Notation::Parser.new(sm) }

  before { allow(sm).to receive(:get_secrets).and_return([record]) }

  it 'stores files as Hash objects' do
    expect(record.files.first).to be_a(Hash)
  end

  %w[a.txt A\ file FileUidBBBBBBBBBBBBBBB].each do |selector|
    it "finds the file by #{selector.inspect}" do
      value = parser.parse("keeper://#{record_uid}/file/#{selector}")
      expect(value).to be_a(Hash)
      expect(value['fileUid']).to eq(file_uid)
    end
  end

  it 'raises NotationError for a file that does not match' do
    expect { parser.parse("keeper://#{record_uid}/file/missing.txt") }
      .to raise_error(KeeperSecretsManager::NotationError, /No files match/)
  end

  it 'sends the file Hash to download_file for auto_download' do
    expect(sm).to receive(:download_file) do |arg|
      expect(arg).to be_a(Hash)
      expect(arg['fileUid']).to eq(file_uid)
      { 'data' => 'hello' }
    end
    value = parser.get_value("keeper://#{record_uid}/file/a.txt", auto_process: true, auto_download: true)
    expect(value).to eq('hello')
  end

  it 'does not log the download URL query' do
    response = instance_double(Net::HTTPResponse, code: '200', body: 'x')
    http = double('http', request: response)
    allow(sm).to receive(:create_http_client).and_return(http)
    allow(sm).to receive(:configure_http_ssl)
    sm.send(:download_encrypted_file, 'https://files.example.invalid/f?sig=secret-signature')
    expect(log_io.string).to include('https://files.example.invalid/f')
    expect(log_io.string).not_to include('secret-signature')
  end

  it 'has no get_file_data method' do
    expect(sm).not_to respond_to(:get_file_data)
  end
end
