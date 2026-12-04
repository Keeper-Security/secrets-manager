# frozen_string_literal: true

require 'spec_helper'

# The write guards must not depend on the get_folders listing leaving out NSF (Keeper Drive) folders. If the
# server lists one, it arrives as a parentless root with AES-GCM data padded to 255 bytes, and is_drive stays false.
# A folder without a parent is never sent to delete_folder or update_folder.
RSpec.describe KeeperSecretsManager::Core::SecretsManager, 'write guards' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:app_key) { crypto.generate_encryption_key_bytes }
  let(:requests) { [] }
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
  end
  let(:manager) { described_class.new(config: config, logger: Logger.new(StringIO.new)) }

  # The listing a server returns when it lists an NSF folder: a classic root, a classic subfolder, and a
  # parentless root with padded AES-GCM data.
  let(:listing) do
    build_folders_response(
      app_key: app_key,
      folders: [
        { uid: 'CLASSICROOT', parent: nil, name: 'Shared' },
        { uid: 'CLASSICSUB', parent: 'CLASSICROOT', name: 'Sub', cipher: :cbc },
        { uid: 'NSFROOT', parent: nil, name: 'Drive', cipher: :gcm, pad_to: 255 }
      ]
    )
  end

  def stub_server(listing_json, delete_items: [])
    allow(manager).to receive(:post_query) do |path, payload, *_rest|
      requests << [path, JSON.parse(JSON.generate(payload.to_h))]
      case path
      when 'get_folders' then listing_json
      when 'delete_folder' then JSON.generate('folders' => delete_items)
      else '{}'
      end
    end
  end

  it 'delete_folder sends only subfolders and answers a listed root with access_denied and no request' do
    stub_server(listing[:json], delete_items: [{ 'folderUid' => 'CLASSICSUB', 'responseCode' => 'ok', 'errorMessage' => '' }])

    results = manager.delete_folder(%w[NSFROOT CLASSICROOT CLASSICSUB])

    delete_request = requests.find { |path, _| path == 'delete_folder' }
    expect(delete_request.last['folderUids']).to eq(['CLASSICSUB'])
    expect(results.map { |r| [r['folderUid'], r['responseCode']] })
      .to eq([%w[NSFROOT access_denied], %w[CLASSICROOT access_denied], %w[CLASSICSUB ok]])
  end

  it 'update_folder raises for a folder without a parent and sends no update request' do
    stub_server(listing[:json])

    expect { manager.update_folder('NSFROOT', 'Renamed') }
      .to raise_error(KeeperSecretsManager::Error, /NSFROOT/)
    expect(requests.map(&:first)).not_to include('update_folder')
  end

  it 'delete_folder sends each UID once and matches the server results by folderUid' do
    two_subs = build_folders_response(
      app_key: app_key,
      folders: [{ uid: 'ROOT', parent: nil, name: 'Shared' },
                { uid: 'A', parent: 'ROOT', name: 'A', cipher: :cbc },
                { uid: 'B', parent: 'ROOT', name: 'B', cipher: :cbc }]
    )
    # The server removes the duplicate UID, so it answers once for A and once for B.
    stub_server(two_subs[:json], delete_items: %w[A B].map { |u| { 'folderUid' => u, 'responseCode' => 'ok', 'errorMessage' => '' } })

    results = manager.delete_folder(%w[A A B])

    expect(requests.find { |path, _| path == 'delete_folder' }.last['folderUids']).to eq(%w[A B])
    expect(results.map { |r| [r['folderUid'], r['responseCode']] }).to eq([%w[A ok], %w[A ok], %w[B ok]])
  end

  it 'create_secret_with_options wraps the record key with the subfolder key when folders: holds both' do
    root_key = crypto.generate_encryption_key_bytes
    sub_key = crypto.generate_encryption_key_bytes
    drive_folder = lambda do |uid, key|
      KeeperSecretsManager::Dto::KeeperFolder.new(uid: uid, name: uid, folder_key: key).tap { |f| f.is_drive = true }
    end
    stub_server('{}')

    options = KeeperSecretsManager::Dto::CreateOptions.new(folder_uid: 'ROOT', subfolder_uid: 'SUB')
    manager.create_secret_with_options(options, { 'title' => 't', 'type' => 'login', 'fields' => [] },
                                       folders: [drive_folder.call('ROOT', root_key), drive_folder.call('SUB', sub_key)])

    record_key = Base64.strict_decode64(requests.find { |path, _| path == 'create_secret' }.last['recordKey'])
    expect(crypto.decrypt_aes_gcm(record_key, sub_key).bytesize).to eq(32)
    expect { crypto.decrypt_aes_gcm(record_key, root_key) }.to raise_error(StandardError)
  end
end
