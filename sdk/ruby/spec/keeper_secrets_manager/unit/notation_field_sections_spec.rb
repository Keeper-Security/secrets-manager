require 'spec_helper'
require 'stringio'

RSpec.describe 'Notation field and custom_field sections' do
  let(:secrets_manager) { double('SecretsManager') }
  let(:parser) { KeeperSecretsManager::Notation::Parser.new(secrets_manager) }

  let(:record) do
    KeeperSecretsManager::Dto::KeeperRecord.new(
      uid: 'sections-uid',
      title: 'Sections Record',
      type: 'login',
      fields: [
        { 'type' => 'note', 'value' => ['standard note'] },
        { 'type' => 'password', 'value' => ['standard-pass'] },
        { 'type' => 'login', 'label' => 'Admin', 'value' => ['admin-user'] },
        { 'type' => 'url', 'value' => ['u1'] },
        { 'type' => 'url', 'value' => ['u2'] }
      ],
      custom: [
        { 'type' => 'text', 'label' => 'Dup', 'value' => ['d1'] },
        { 'type' => 'text', 'label' => 'Dup', 'value' => ['d2'] },
        { 'type' => 'text', 'label' => 'password', 'value' => ['custom-pass'] }
      ]
    )
  end

  before do
    allow(secrets_manager).to receive(:get_secrets).and_return([record])
  end

  describe '#parse' do
    it 'raises when custom_field names a standard field' do
      expect { parser.parse('keeper://sections-uid/custom_field/note') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'note' not found")
    end

    it 'raises when custom_field matches more than one custom field' do
      expect { parser.parse('keeper://sections-uid/custom_field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Multiple fields match 'Dup'")
    end

    it 'raises when field names only custom fields' do
      expect { parser.parse('keeper://sections-uid/field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'Dup' not found")
    end

    it 'raises when field matches more than one standard field' do
      expect { parser.parse('keeper://sections-uid/field/url') }
        .to raise_error(KeeperSecretsManager::NotationError, "Multiple fields match 'url'")
    end

    it 'returns the custom value for custom_field when a standard field has the same type' do
      expect(parser.parse('keeper://sections-uid/custom_field/password')).to eq('custom-pass')
    end

    it 'returns the standard value for field when a custom field has the same label' do
      expect(parser.parse('keeper://sections-uid/field/password')).to eq('standard-pass')
    end

    it 'returns the custom value for custom_field with an index' do
      expect(parser.parse('keeper://sections-uid/custom_field/password[0]')).to eq('custom-pass')
    end

    it 'finds a standard field by its label' do
      expect(parser.parse('keeper://sections-uid/field/Admin')).to eq('admin-user')
    end

    it 'raises when custom_field names a label that only a standard field has' do
      expect { parser.parse('keeper://sections-uid/custom_field/Admin') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'Admin' not found")
    end
  end

  describe '#get_notation_results' do
    it 'raises when custom_field names a standard field' do
      expect { parser.get_notation_results('keeper://sections-uid/custom_field/note') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'note' not found")
    end

    it 'raises when custom_field matches more than one custom field' do
      expect { parser.get_notation_results('keeper://sections-uid/custom_field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Multiple fields match 'Dup'")
    end

    it 'raises when field names only custom fields' do
      expect { parser.get_notation_results('keeper://sections-uid/field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'Dup' not found")
    end

    it 'raises when field matches more than one standard field' do
      expect { parser.get_notation_results('keeper://sections-uid/field/url') }
        .to raise_error(KeeperSecretsManager::NotationError, "Multiple fields match 'url'")
    end

    it 'returns the custom value for custom_field when a standard field has the same type' do
      expect(parser.get_notation_results('keeper://sections-uid/custom_field/password')).to eq(['custom-pass'])
    end

    it 'returns the standard value for field when a custom field has the same label' do
      expect(parser.get_notation_results('keeper://sections-uid/field/password')).to eq(['standard-pass'])
    end

    it 'returns the custom value for custom_field with an index' do
      expect(parser.get_notation_results('keeper://sections-uid/custom_field/password[0]')).to eq(['custom-pass'])
    end

    it 'finds a standard field by its label' do
      expect(parser.get_notation_results('keeper://sections-uid/field/Admin')).to eq(['admin-user'])
    end
  end

  describe 'lists that are missing or hold entries that are not objects' do
    it 'raises NotationError when the custom list is nil' do
      record.custom = nil
      expect { parser.get_notation_results('keeper://sections-uid/custom_field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'Dup' not found")
      expect { parser.parse('keeper://sections-uid/custom_field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Field 'Dup' not found")
    end

    it 'skips entries that are not objects' do
      record.fields.unshift('not a field', nil, 42)
      expect(parser.get_notation_results('keeper://sections-uid/field/password')).to eq(['standard-pass'])
      expect(parser.parse('keeper://sections-uid/field/password')).to eq('standard-pass')
    end
  end

  describe 'SecretsManager wrappers' do
    let(:log_io) { StringIO.new }
    let(:storage) do
      KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })
    end
    let(:sm) { KeeperSecretsManager.new(config: storage, logger: Logger.new(log_io)) }

    before do
      allow(sm).to receive(:get_secrets).and_return([record])
    end

    it 'try_get_notation_results returns an empty list when custom_field matches more than one field' do
      expect(sm.try_get_notation_results('keeper://sections-uid/custom_field/Dup')).to eq([])
      expect(log_io.string).to include("Multiple fields match 'Dup'")
    end

    it 'try_get_notation_results returns an empty list when custom_field names a standard field' do
      expect(sm.try_get_notation_results('keeper://sections-uid/custom_field/note')).to eq([])
    end

    it 'try_get_notation returns an empty list when custom_field matches more than one field' do
      expect(sm.try_get_notation('keeper://sections-uid/custom_field/Dup')).to eq([])
    end

    it 'get_notation raises when custom_field matches more than one field' do
      expect { sm.get_notation('keeper://sections-uid/custom_field/Dup') }
        .to raise_error(KeeperSecretsManager::NotationError, "Multiple fields match 'Dup'")
    end

    it 'get_notation_results returns the custom value for custom_field' do
      expect(sm.get_notation_results('keeper://sections-uid/custom_field/password')).to eq(['custom-pass'])
    end
  end
end
