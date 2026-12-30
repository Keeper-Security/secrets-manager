require 'spec_helper'

# A reply list can hold an entry that is not a JSON object, such as null. The SDK skips that entry, logs the
# skip without the entry content, and still returns every valid record and folder.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:utils) { KeeperSecretsManager::Utils }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:log) { StringIO.new }
  let(:string_marker) { 'STRINGENTRYmarker' }
  let(:number_marker) { 987_654_321_123 }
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

  def record_wrapped_by(wrap_key, uid, title: 'Title', files: nil)
    record_key = SecureRandom.random_bytes(32)
    text = JSON.generate('title' => title, 'type' => 'login', 'fields' => [])
    rec = {
      'recordUid' => uid,
      'recordKey' => b64(crypto.encrypt_aes_gcm(record_key, wrap_key)),
      'data' => b64(crypto.encrypt_aes_gcm(text, record_key))
    }
    rec['files'] = files.call(record_key) if files
    rec
  end

  def file_entry(uid, record_key, name)
    file_key = SecureRandom.random_bytes(32)
    {
      'fileUid' => uid,
      'fileKey' => b64(crypto.encrypt_aes_gcm(file_key, record_key)),
      'data' => b64(crypto.encrypt_aes_gcm(JSON.generate('name' => name, 'title' => name), file_key))
    }
  end

  def root_folder(uid, folder_key, name, records: [])
    {
      'folderUid' => uid,
      'folderKey' => b64(crypto.encrypt_aes_gcm(folder_key, app_key)),
      'data' => b64(crypto.encrypt_aes_cbc(JSON.generate('name' => name), folder_key)),
      'records' => records
    }
  end

  def child_folder(uid, parent_uid, parent_key, folder_key, name)
    {
      'folderUid' => uid,
      'parent' => parent_uid,
      'folderKey' => b64(crypto.encrypt_aes_cbc(folder_key, parent_key)),
      'data' => b64(crypto.encrypt_aes_cbc(JSON.generate('name' => name), folder_key)),
      'records' => []
    }
  end

  def skip_lines(kind)
    log.string.scan("Skipped a #{kind} entry that is not a JSON object").size
  end

  def expect_clean_log
    expect(log.string).not_to include(string_marker)
    expect(log.string).not_to include(number_marker.to_s)
    expect(log.string).not_to include('NoMethodError')
    expect(log.string).not_to include('TypeError')
  end

  describe 'get_secrets' do
    it 'skips null, String, number, and Array entries in the records list' do
      valid = record_wrapped_by(app_key, 'RecordUid000000000001', title: 'Kept')
      reply('records' => [nil, string_marker, number_marker, ['nested'], valid], 'folders' => [])

      records = nil
      expect { records = sm.get_secrets }.not_to raise_error

      expect(records.map(&:uid)).to eq(['RecordUid000000000001'])
      expect(records.first.title).to eq('Kept')
      expect(skip_lines('record')).to eq(4)
      expect(log.string).not_to include('nested')
      expect_clean_log
    end

    it 'skips a null folder entry before and after a valid folder, and still decrypts its subfolder' do
      root_key = SecureRandom.random_bytes(32)
      child_key = SecureRandom.random_bytes(32)
      in_root = record_wrapped_by(root_key, 'RecordUid000000000002', title: 'InRoot')
      reply('records' => [], 'folders' => [
              nil,
              root_folder('FolderUid00000000001', root_key, 'Root', records: [in_root]),
              string_marker,
              child_folder('FolderUid00000000002', 'FolderUid00000000001', root_key, child_key, 'Child'),
              nil
            ])

      response = nil
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error

      expect(response.folders.map(&:uid)).to eq(%w[FolderUid00000000001 FolderUid00000000002])
      expect(response.folders.map(&:name)).to eq(%w[Root Child])
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000002'])
      expect(skip_lines('folder')).to eq(3)
      expect_clean_log
    end

    it 'still marks an NSF folder when the folders list holds a null entry' do
      folder_key = SecureRandom.random_bytes(32)
      reply('records' => [], 'folders' => [nil, root_folder('FolderUid00000000003', folder_key, 'Drive')])

      response = nil
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error

      expect(response.folders.map(&:uid)).to eq(['FolderUid00000000003'])
      expect(response.folders.first.is_drive).to be(true)
      expect_clean_log
    end

    it 'skips a null entry in the records list of a folder' do
      folder_key = SecureRandom.random_bytes(32)
      valid = record_wrapped_by(folder_key, 'RecordUid000000000003', title: 'InFolder')
      reply('records' => [], 'folders' => [
              root_folder('FolderUid00000000004', folder_key, 'Folder', records: [nil, valid, number_marker])
            ])

      response = nil
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error

      expect(response.folders.first.records.map(&:uid)).to eq(['RecordUid000000000003'])
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000003'])
      expect(response.records.first.folder_uid).to eq('FolderUid00000000004')
      expect(skip_lines('record')).to eq(2)
      expect_clean_log
    end

    it 'skips a null entry in the files list of a record and keeps the record and its valid file' do
      files = ->(record_key) { [nil, file_entry('FileUid0000000000001', record_key, 'kept.txt'), string_marker] }
      reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000004', files: files)], 'folders' => [])

      records = nil
      expect { records = sm.get_secrets }.not_to raise_error

      expect(records.map(&:uid)).to eq(['RecordUid000000000004'])
      expect(records.first.files.map { |f| f['fileUid'] }).to eq(['FileUid0000000000001'])
      expect(records.first.files.first['name']).to eq('kept.txt')
      expect(skip_lines('file')).to eq(2)
      expect_clean_log
    end

    it 'skips a records or files value that is a JSON object instead of an array' do
      folder_key = SecureRandom.random_bytes(32)
      files = ->(_record_key) { { 'k' => string_marker } }
      in_folder = record_wrapped_by(folder_key, 'RecordUid000000000006', title: 'InFolder', files: files)
      reply('records' => { 'k' => record_wrapped_by(app_key, 'RecordUid000000000007') },
            'folders' => [root_folder('FolderUid00000000007', folder_key, 'Folder', records: [in_folder])])

      response = nil
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error

      expect(response.folders.map(&:uid)).to eq(['FolderUid00000000007'])
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000006'])
      expect(response.records.first.files).to eq([])
      expect(log.string.scan('Skipped a record list that is not a JSON array').size).to eq(1)
      expect(log.string.scan('Skipped a file list that is not a JSON array').size).to eq(1)
      expect_clean_log
    end

    it 'skips a folders value or a folder records value that is a JSON object instead of an array' do
      folder_key = SecureRandom.random_bytes(32)
      valid_folder = root_folder('FolderUid00000000008', folder_key, 'Folder')
      valid_folder['records'] = { 'k' => record_wrapped_by(folder_key, 'RecordUid000000000008') }
      reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000009')], 'folders' => [valid_folder])

      response = nil
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error
      expect(response.folders.map(&:uid)).to eq(['FolderUid00000000008'])
      expect(response.folders.first.records).to eq([])
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000009'])

      reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000010')],
            'folders' => { 'k' => root_folder('FolderUid00000000009', folder_key, 'Folder') })
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error
      expect(response.folders).to eq([])
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000010'])
      expect(log.string.scan('Skipped a record list that is not a JSON array').size).to eq(1)
      expect(log.string.scan('Skipped a folder list that is not a JSON array').size).to eq(1)
      expect_clean_log
    end

    it 'keeps the other folders and records when a folder entry has data that is not a String' do
      folder_key = SecureRandom.random_bytes(32)
      odd = root_folder('FolderUid00000000010', SecureRandom.random_bytes(32), 'Odd')
      odd['data'] = number_marker
      reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000011')],
            'folders' => [odd, root_folder('FolderUid00000000011', folder_key, 'Kept')])

      response = nil
      expect { response = sm.get_secrets(full_response: true) }.not_to raise_error

      expect(response.folders.map(&:uid)).to include('FolderUid00000000011')
      expect(response.folders.find { |f| f.uid == 'FolderUid00000000011' }.is_drive).to be(true)
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000011'])
      expect(log.string).not_to include(number_marker.to_s)
    end

    it 'returns the same result as before for a reply with only valid entries' do
      root_key = SecureRandom.random_bytes(32)
      child_key = SecureRandom.random_bytes(32)
      reply('records' => [record_wrapped_by(app_key, 'RecordUid000000000005')], 'folders' => [
              root_folder('FolderUid00000000012', root_key, 'Root'),
              child_folder('FolderUid00000000013', 'FolderUid00000000012', root_key, child_key, 'Child')
            ])

      response = sm.get_secrets(full_response: true)
      expect(response.records.map(&:uid)).to eq(['RecordUid000000000005'])
      expect(response.folders.map(&:uid)).to eq(%w[FolderUid00000000012 FolderUid00000000013])
      expect(response.folders.map(&:name)).to eq(%w[Root Child])
      expect(log.string).not_to include('Skipped a')
    end
  end

  describe 'get_folders' do
    it 'skips null, String, and number entries and still decrypts a subfolder after them' do
      root_key = SecureRandom.random_bytes(32)
      child_key = SecureRandom.random_bytes(32)
      reply('folders' => [
              nil,
              number_marker,
              root_folder('FolderUid00000000005', root_key, 'Root'),
              string_marker,
              child_folder('FolderUid00000000006', 'FolderUid00000000005', root_key, child_key, 'Child'),
              nil
            ])

      folders = nil
      expect { folders = sm.get_folders }.not_to raise_error

      expect(folders.map(&:uid)).to eq(%w[FolderUid00000000005 FolderUid00000000006])
      expect(folders.map(&:name)).to eq(%w[Root Child])
      expect(skip_lines('folder')).to eq(4)
      expect_clean_log
    end

    it 'skips a folders value that is a JSON object instead of an array' do
      reply('folders' => { 'k' => root_folder('FolderUid00000000014', SecureRandom.random_bytes(32), 'Root') })

      folders = nil
      expect { folders = sm.get_folders }.not_to raise_error

      expect(folders).to eq([])
      expect(log.string.scan('Skipped a folder list that is not a JSON array').size).to eq(1)
      expect_clean_log
    end
  end
end
