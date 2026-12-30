# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'

# A config that the parser cannot read must raise ConfigurationError with a fixed message.
# The JSON parser message quotes the config text, so the error must not pass it on.
RSpec.describe 'Config parse errors' do
  let(:client_id_marker) { 'CLIENTIDMARKERc1d7e9' }
  let(:private_key_marker) { 'PRIVATEKEYMARKERp4k2q8' }
  let(:app_key_marker) { 'APPKEYMARKERa9x3z5' }
  let(:markers) { [client_id_marker, private_key_marker, app_key_marker] }

  let(:config_hash) do
    {
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => client_id_marker,
      'privateKey' => private_key_marker,
      'appKey' => app_key_marker,
      'serverPublicKeyId' => '10'
    }
  end
  let(:valid_json) { JSON.generate(config_hash) }

  # Each value fails to parse. The hostname is the first key, so a break in its
  # value comes before every marker.
  let(:bad_configs) do
    pretty = JSON.pretty_generate(config_hash)
    {
      'truncated JSON' => valid_json[0..-3],
      'a raw line break inside a string value' => valid_json.sub('mock.keeper', "mock.\nkeeper"),
      'pretty JSON with a hard wrap inside a value' => pretty.sub('mock.keeper', "mock.\n  keeper"),
      'pretty JSON with a hard wrap inside a key value' => pretty.sub(private_key_marker, "PRIVATE\nKEYMARKERp4k2q8"),
      'an unquoted value' => valid_json.sub("\"#{client_id_marker}\"", client_id_marker),
      'bytes that are not UTF-8 before the JSON' => "\xFF\xFE".b + valid_json.b,
      'a UTF-8 string with bytes that are not UTF-8 before the JSON' => "\xFF\xFE" + valid_json
    }
  end

  let(:non_object_configs) do
    {
      'an array' => JSON.generate(markers),
      'an empty array' => '[]',
      'a number' => '123',
      'a string' => JSON.generate(client_id_marker),
      'null' => 'null'
    }
  end

  # Checks the error class, the message, the cause, and that no config text leaks.
  def expect_clean_error(error, message, extra_texts = [])
    expect(error).to be_a(KeeperSecretsManager::ConfigurationError)
    expect(error).to be_a(KeeperSecretsManager::Error)
    expect(error.message).to eq(message)
    expect(error.cause).to be_nil
    outputs = [error.message, error.full_message(highlight: false), error.inspect]
    (markers + ['PRIVATE', 'KEYMARKER'] + extra_texts).each do |text|
      outputs.each { |output| expect(output).not_to include(text) }
    end
  end

  def capture_error
    yield
    nil
  rescue StandardError => e
    e
  end

  describe KeeperSecretsManager::Storage::InMemoryStorage do
    let(:not_json) { 'The KSM config is not valid JSON' }
    let(:not_object) { 'The KSM config must be a JSON object' }

    it 'raises a clean error for each config that is not valid JSON' do
      bad_configs.each do |name, text|
        error = capture_error { described_class.new(text) }
        expect(error).not_to be_nil, "no error for #{name}"
        expect_clean_error(error, not_json)
      end
    end

    it 'raises a clean error for base64 of truncated JSON' do
      encoded = Base64.strict_encode64(valid_json[0..-3])
      error = capture_error { described_class.new(encoded) }
      expect_clean_error(error, not_json, [encoded[8, 24]])
    end

    it 'raises a clean error for base64 of JSON with a raw line break inside a value' do
      encoded = Base64.strict_encode64(valid_json.sub('mock.keeper', "mock.\nkeeper"))
      error = capture_error { described_class.new(encoded) }
      expect_clean_error(error, not_json, [encoded[8, 24]])
    end

    # The storage reads "123" and "null" as base64, so only the other values are plain here.
    it 'raises a clean error for plain JSON that is not an object' do
      non_object_configs.slice('an array', 'an empty array', 'a string').each do |name, text|
        error = capture_error { described_class.new(text) }
        expect(error).not_to be_nil, "no error for #{name}"
        expect_clean_error(error, not_object)
      end
    end

    it 'raises a clean error for base64 of JSON that is not an object' do
      non_object_configs.each do |name, text|
        error = capture_error { described_class.new(Base64.strict_encode64(text)) }
        expect(error).not_to be_nil, "no error for #{name}"
        expect_clean_error(error, not_object)
      end
    end

    it 'raises a clean error for a short value that reads as base64' do
      %w[123 null].each do |text|
        error = capture_error { described_class.new(text) }
        expect(error).not_to be_nil, "no error for #{text}"
        expect_clean_error(error, not_json)
      end
    end

    it 'raises a clean error for a Windows-31J string that does not convert to UTF-8' do
      text = valid_json.sub('mock', "\x81\"mock").force_encoding('Windows-31J')
      error = capture_error { described_class.new(text) }
      expect_clean_error(error, not_json)
    end

    it 'raises a clean error for an empty string' do
      error = capture_error { described_class.new('') }
      expect_clean_error(error, not_json)
    end

    it 'gives no cause when it is created inside a rescue block' do
      error = capture_error do
        begin
          raise "outer #{client_id_marker}"
        rescue StandardError
          described_class.new('[]')
        end
      end
      expect_clean_error(error, not_object)
    end

    it 'still loads a valid plain JSON config' do
      storage = described_class.new(valid_json)
      expect(storage.get_string('clientId')).to eq(client_id_marker)
      expect(storage.get_string('appKey')).to eq(app_key_marker)
    end

    it 'still loads a valid base64 config' do
      storage = described_class.new(Base64.strict_encode64(valid_json))
      expect(storage.get_string('clientId')).to eq(client_id_marker)
      expect(storage.get_string('privateKey')).to eq(private_key_marker)
    end

    it 'raises a clean error from from_config' do
      error = capture_error { KeeperSecretsManager.from_config(Base64.strict_encode64(valid_json[0..-3])) }
      expect_clean_error(error, not_json)
    end
  end

  describe KeeperSecretsManager::Storage::FileStorage do
    around do |example|
      Dir.mktmpdir do |dir|
        @dir = dir
        example.run
      end
    end

    let(:path) { File.join(@dir, 'keeper_config.json') }
    let(:not_json) { "Failed to parse config file #{path}: the file is not valid JSON" }
    let(:not_object) { "Failed to parse config file #{path}: the file must hold a JSON object" }

    def write_config(text)
      File.binwrite(path, text)
    end

    it 'raises a clean error for each config file that is not valid JSON' do
      bad_configs.each do |name, text|
        write_config(text)
        error = capture_error { described_class.new(path) }
        expect(error).not_to be_nil, "no error for #{name}"
        expect_clean_error(error, not_json)
      end
    end

    it 'raises a clean error for a file that holds base64 of truncated JSON' do
      encoded = Base64.strict_encode64(valid_json[0..-3])
      write_config(encoded)
      error = capture_error { described_class.new(path) }
      expect_clean_error(error, not_json, [encoded[0, 8], encoded[8, 24]])
    end

    it 'raises a clean error for a file that holds JSON that is not an object' do
      non_object_configs.each do |name, text|
        write_config(text)
        error = capture_error { described_class.new(path) }
        expect(error).not_to be_nil, "no error for #{name}"
        expect_clean_error(error, not_object)
      end
    end

    it 'raises a clean error for a file that does not convert to UTF-8 from the default external encoding' do
      write_config(valid_json.sub('mock', "\x81\"mock"))
      saved = Encoding.default_external
      begin
        Encoding.default_external = 'Windows-31J'
        error = capture_error { described_class.new(path) }
      ensure
        Encoding.default_external = saved
      end
      expect_clean_error(error, not_json)
    end

    it 'gives no cause when it is created inside a rescue block' do
      write_config('[]')
      error = capture_error do
        begin
          raise "outer #{client_id_marker}"
        rescue StandardError
          described_class.new(path)
        end
      end
      expect_clean_error(error, not_object)
    end

    it 'raises a clean error from from_file' do
      write_config(valid_json[0..-3])
      error = capture_error { KeeperSecretsManager.from_file(path) }
      expect_clean_error(error, not_json)
    end

    it 'still loads an empty file as an empty config' do
      write_config("  \n")
      storage = described_class.new(path)
      expect(storage.get_string('clientId')).to be_nil
    end

    it 'still loads a valid config file' do
      write_config(JSON.pretty_generate(config_hash))
      storage = described_class.new(path)
      expect(storage.get_string('clientId')).to eq(client_id_marker)
      expect(storage.get_string('appKey')).to eq(app_key_marker)
    end
  end

  describe 'SecretsManager.new with KSM_CONFIG' do
    def with_ksm_config(value)
      saved = ENV.fetch('KSM_CONFIG', nil)
      ENV['KSM_CONFIG'] = value
      yield
    ensure
      if saved.nil?
        ENV.delete('KSM_CONFIG')
      else
        ENV['KSM_CONFIG'] = saved
      end
    end

    def new_manager
      KeeperSecretsManager::Core::SecretsManager.new(logger: Logger.new(StringIO.new))
    end

    it 'raises a clean error for base64 of truncated JSON' do
      encoded = Base64.strict_encode64(valid_json[0..-3])
      error = with_ksm_config(encoded) { capture_error { new_manager } }
      expect_clean_error(error, 'The KSM config is not valid JSON', [encoded[8, 24]])
    end

    it 'raises a clean error for JSON with a raw line break inside a value' do
      error = with_ksm_config(valid_json.sub('mock.keeper', "mock.\nkeeper")) { capture_error { new_manager } }
      expect_clean_error(error, 'The KSM config is not valid JSON')
    end

    it 'raises a clean error for bytes that are not UTF-8 before the JSON' do
      error = with_ksm_config("\xFF\xFE" + valid_json) { capture_error { new_manager } }
      expect_clean_error(error, 'The KSM config is not valid JSON')
    end

    it 'raises a clean error for JSON that is not an object' do
      error = with_ksm_config(JSON.generate(markers)) { capture_error { new_manager } }
      expect_clean_error(error, 'The KSM config must be a JSON object')
    end

    it 'still loads a valid base64 config' do
      config = config_hash.merge('appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)))
      manager = with_ksm_config(Base64.strict_encode64(JSON.generate(config))) { new_manager }
      expect(manager.config.get_string('clientId')).to eq(client_id_marker)
    end
  end
end
