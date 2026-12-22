# frozen_string_literal: true

require 'spec_helper'

RSpec.describe KeeperSecretsManager::Core::SecretsManager, '#get_file_data' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:app_key) { crypto.generate_encryption_key_bytes }
  let(:record_key) { crypto.generate_encryption_key_bytes }
  let(:file_key) { crypto.generate_encryption_key_bytes }
  let(:record_uid) { 'OwnerRecordAAAAAAAAAAA' }
  let(:other_record_uid) { 'OtherRecordBBBBBBBBBBB' }
  let(:file_uid) { 'FileUidCCCCCCCCCCCCCCC' }
  let(:file_url) { 'https://files.example.invalid/file?signature=mock' }
  let(:file_bytes) { "\x00\xFF\x80\r\n".b }
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'keeper.example.invalid',
      'clientId' => 'mock-client-id',
      'appKey' => Base64.strict_encode64(app_key)
    )
  end
  let(:manager) { described_class.new(config: config, logger: Logger.new(nil)) }
  let(:attachment) do
    metadata = { 'name' => 'test.bin', 'size' => file_bytes.bytesize }.to_json
    {
      'fileUid' => file_uid,
      'fileKey' => encrypt(file_key, record_key),
      'data' => encrypt(metadata, file_key),
      'url' => file_url
    }
  end

  def encrypt(data, key)
    Base64.strict_encode64(crypto.encrypt_aes_gcm(data, key))
  end

  def encrypted_record(uid, files)
    data = { 'title' => 'Test record', 'type' => 'login', 'fields' => [] }.to_json
    {
      'recordUid' => uid,
      'recordKey' => encrypt(record_key, app_key),
      'data' => encrypt(data, record_key),
      'files' => files
    }
  end

  def expect_record_request(records, requested_records: nil)
    expect(manager).to receive(:post_query)
      .with('get_secret', have_attributes(requested_records: requested_records))
      .once.and_return({ 'records' => records }.to_json)
  end

  def stub_file_download
    stub_request(:get, file_url).to_return(body: crypto.encrypt_aes_gcm(file_bytes, file_key))
  end

  it 'returns decrypted binary bytes for an exact attachment UID' do
    other_attachment = attachment.merge('fileUid' => file_uid.downcase, 'url' => nil)
    expect_record_request([
      encrypted_record(other_record_uid, [other_attachment]),
      encrypted_record(record_uid, [attachment])
    ])
    download = stub_file_download

    expect(manager.get_file_data(file_uid)).to eq(file_bytes)
    expect(download).to have_been_requested.once
  end

  it 'requests only the owner record when record_uid is set' do
    expect_record_request([encrypted_record(record_uid, [attachment])], requested_records: [record_uid])
    download = stub_file_download

    expect(manager.get_file_data(file_uid, record_uid: record_uid)).to eq(file_bytes)
    expect(download).to have_been_requested.once
  end

  it 'does not look up an attachment by name' do
    expect_record_request([encrypted_record(record_uid, [attachment])])
    expect(manager).not_to receive(:download_file)

    expect { manager.get_file_data('test.bin') }.to raise_error(KeeperSecretsManager::Error, 'File not found: test.bin')
  end

  it 'does not search another record if the owner record has no match' do
    expect_record_request([
      encrypted_record(record_uid, []),
      encrypted_record(other_record_uid, [attachment])
    ], requested_records: [record_uid])
    expect(manager).not_to receive(:download_file)

    expect { manager.get_file_data(file_uid, record_uid: record_uid) }
      .to raise_error(KeeperSecretsManager::Error, "File not found: #{file_uid}")
  end

  it 'raises the download error if the attachment has no download URL' do
    expect_record_request([encrypted_record(record_uid, [attachment.merge('url' => nil)])])

    expect { manager.get_file_data(file_uid) }
      .to raise_error(KeeperSecretsManager::Error, "No download URL available for file #{file_uid}")
  end

  it 'does not request records for an empty file UID' do
    expect(manager).not_to receive(:post_query)

    expect { manager.get_file_data('') }.to raise_error(ArgumentError, 'File UID is required')
  end

  it 'does not request records for an empty owner record UID' do
    expect(manager).not_to receive(:post_query)

    expect { manager.get_file_data(file_uid, record_uid: '') }
      .to raise_error(ArgumentError, 'Record UID must be a non-empty String')
  end
end
