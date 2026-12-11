# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'base64'
require 'securerandom'
require 'stringio'

# An NSF folder reaches the SDK as a root (no parent) whose data is AES-GCM, zero-padded by the server to
# 255 bytes. A classic root has AES-CBC data. The cipher is found by trying AES-GCM, never from the length.
RSpec.describe KeeperSecretsManager::Core::SecretsManager, 'root folder with an AES-GCM name' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:log) { StringIO.new }
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
  end
  let(:sm) { described_class.new(config: config, logger: Logger.new(log), log_level: Logger::DEBUG) }

  def stub_response(roots)
    fixture = build_folders_response(app_key: app_key, folders: roots)
    allow(sm).to receive(:post_query).and_return(fixture[:json])
  end

  def gcm_value_ending_in_zeros(json, key, count)
    loop do
      value = crypto.encrypt_aes_gcm(json, key)
      return value if value.bytes.last(count).all?(&:zero?)
    end
  end

  def cbc_value_ending_in_zero(json, key)
    loop do
      value = crypto.encrypt_aes_cbc(json, key)
      return value if value.bytes.last.zero?
    end
  end

  {
    'get_folders' => ->(sm) { sm.get_folders },
    'get_secrets' => ->(sm) { sm.get_secrets(full_response: true).folders }
  }.each do |path, read|
    context "read through #{path}" do
      let(:folders) { read.call(sm).to_h { |f| [f.uid, f] } }

      it 'reads an AES-GCM name and sets use_gcm (AC1)' do
        stub_response([{ uid: 'ROOT', parent: nil, name: 'GcmRootZq', cipher: :gcm }])

        expect(folders['ROOT'].name).to eq('GcmRootZq')
        expect(folders['ROOT'].use_gcm).to be(true)
      end

      it 'reads a name that the server zero-padded to 255 bytes (AC2)' do
        stub_response([{ uid: 'ROOT', parent: nil, name: 'PaddedZq', cipher: :gcm, pad_to: 255 }])

        expect(folders['ROOT'].name).to eq('PaddedZq')
        expect(folders['ROOT'].use_gcm).to be(true)
      end

      [1, 2].each do |zeros|
        it "reads a padded name whose GCM tag ends in #{zeros} zero byte(s) (AC3)" do
          data_for = lambda do |key|
            value = gcm_value_ending_in_zeros('{"name":"TagZeroZq"}', key, zeros)
            value + ("\x00".b * (255 - value.bytesize))
          end
          stub_response([{ uid: 'ROOT', parent: nil, name: 'x', data_for: data_for }])

          expect(folders['ROOT'].name).to eq('TagZeroZq')
          expect(folders['ROOT'].use_gcm).to be(true)
        end
      end

      it 'reads an AES-CBC root with use_gcm false (AC4)' do
        stub_response([{ uid: 'ROOT', parent: nil, name: 'CbcRootZq' }])

        expect(folders['ROOT'].name).to eq('CbcRootZq')
        expect(folders['ROOT'].use_gcm).to be(false)
      end

      it 'reads an AES-CBC root whose ciphertext ends in a zero byte (AC9)' do
        data_for = ->(key) { cbc_value_ending_in_zero('{"name":"CbcZeroZq"}', key) }
        stub_response([{ uid: 'ROOT', parent: nil, name: 'x', data_for: data_for }])

        expect(folders['ROOT'].name).to eq('CbcZeroZq')
        expect(folders['ROOT'].use_gcm).to be(false)
      end

      it 'returns an empty name and use_gcm true for GCM data that is not JSON, and logs no data (AC8)' do
        data_for = ->(key) { crypto.encrypt_aes_gcm('not json ZzDataZz', key) }
        stub_response([{ uid: 'ROOT', parent: nil, name: 'x', data_for: data_for }])

        expect(folders['ROOT'].name).to eq('')
        expect(folders['ROOT'].use_gcm).to be(true)
        expect(log.string).not_to include('ZzData')
      end
    end
  end

  context 'data that neither cipher reads' do
    let(:junk) { ->(_key) { SecureRandom.random_bytes(64).tr("\x00".b, "\x01".b) } }
    let(:short) { ->(_key) { SecureRandom.random_bytes(10).tr("\x00".b, "\x01".b) } }
    let(:roots) do
      [{ uid: 'BAD', parent: nil, name: 'x', data_for: data_for }, { uid: 'GOOD', parent: nil, name: 'GoodRootZq' }]
    end

    [%i[junk AC5], %i[short AC10]].each do |kind, ac|
      context "#{kind} data (#{ac})" do
        let(:data_for) { public_send(kind) }

        it 'skips the folder in get_folders without raising' do
          stub_response(roots)

          expect(sm.get_folders.map(&:uid)).to eq(['GOOD'])
        end

        it 'keeps the folder with an empty name in get_secrets, so its records stay' do
          stub_response(roots)

          folders = sm.get_secrets(full_response: true).folders.to_h { |f| [f.uid, f] }
          expect(folders.keys).to contain_exactly('BAD', 'GOOD')
          expect(folders['BAD'].name).to eq('')
        end
      end
    end

    it 'stops after GCM_TAG_LENGTH + 1 GCM tries for data with long zero padding' do
      data = junk.call(app_key) + ("\x00".b * 10_000)
      allow(crypto).to receive(:decrypt_aes_gcm).and_call_original

      expect(sm.send(:decrypt_root_folder_data, data, app_key)).to be_nil
      expect(crypto).to have_received(:decrypt_aes_gcm).exactly(crypto::GCM_TAG_LENGTH + 1).times
    end
  end
end
