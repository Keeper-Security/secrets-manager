# frozen_string_literal: true

require 'spec_helper'
require 'base64'
require 'logger'
require 'securerandom'
require 'stringio'

# DEBUG lines for a request must not show the transmission key
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:utils) { KeeperSecretsManager::Utils }
  let(:log) { StringIO.new }
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new({
      'hostname' => 'keepersecurity.com',
      'clientId' => Base64.strict_encode64('test-client'),
      'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
    })
  end
  let(:manager) { described_class.new(config: config, logger: Logger.new(log), log_level: Logger::DEBUG) }

  it 'labels the TransmissionKey header line as encrypted and does not log the transmission key' do
    tk = manager.send(:generate_transmission_key, '10', nil)
    payload = KeeperSecretsManager::Dto::EncryptedPayload.new(encrypted_payload: 'body', signature: 'sig')
    response = double('response', code: '200', body: 'ok')
    allow(manager).to receive(:create_http_client).and_return(double('http', request: response))
    allow(manager).to receive(:configure_http_ssl)

    manager.send(:post_function, 'https://keepersecurity.com/api/rest/sm/v1/get_secret', tk, payload)

    header_prefix = utils.bytes_to_base64(tk.encrypted_key)[0..50]
    expect(log.string).to include("TransmissionKey header (encrypted): #{header_prefix}...")
    expect(log.string).not_to include(utils.bytes_to_base64(tk.key)[0..7])
  end
end
