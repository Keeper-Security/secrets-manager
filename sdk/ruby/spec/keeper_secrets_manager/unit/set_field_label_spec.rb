require 'spec_helper'

RSpec.describe KeeperSecretsManager::Dto::KeeperRecord, '#set_field with a label' do
  let(:record) do
    described_class.new(
      'recordUid' => 'set-field-record-uid',
      'data' => {
        'title' => 'Set Field Record',
        'type' => 'login',
        'fields' => [
          { 'type' => 'login', 'value' => ['standard-login'] },
          { 'type' => 'password', 'value' => ['standard-password'] },
          { 'type' => 'url', 'label' => 'Admin URL', 'value' => ['https://standard.example'] }
        ],
        'custom' => [
          { 'type' => 'password', 'label' => 'Database Password', 'value' => ['custom-password'] },
          { 'type' => 'text', 'label' => 'Environment', 'value' => ['staging'] }
        ]
      }
    )
  end

  let(:standard_password) { record.to_h['fields'].find { |f| f['type'] == 'password' } }
  let(:custom_password) { record.to_h['custom'].find { |f| f['label'] == 'Database Password' } }

  it 'changes only the custom field that has the label' do
    record.set_field('password', 'new-custom-password', 'Database Password')

    expect(custom_password).to eq(
      'type' => 'password', 'label' => 'Database Password', 'value' => ['new-custom-password']
    )
    expect(standard_password).to eq('type' => 'password', 'value' => ['standard-password'])
    expect(standard_password).not_to have_key('label')
  end

  it 'keeps the other fields of the record unchanged' do
    before = Marshal.load(Marshal.dump(record.to_h))
    record.set_field('password', 'new-custom-password', 'Database Password')
    after = record.to_h

    expect(after['fields']).to eq(before['fields'])
    expect(after['custom'].length).to eq(before['custom'].length)
    expect(after['custom'][1]).to eq(before['custom'][1])
  end

  it 'changes the standard field of the type when no label is given' do
    record.set_field('password', 'new-standard-password')

    expect(standard_password).to eq('type' => 'password', 'value' => ['new-standard-password'])
    expect(custom_password['value']).to eq(['custom-password'])
  end

  it 'adds a new custom field when no field has the label' do
    record.set_field('password', 'other-password', 'Backup Password')
    hash = record.to_h

    expect(hash['custom'].length).to eq(3)
    expect(hash['custom'].last).to eq(
      'type' => 'password', 'label' => 'Backup Password', 'value' => ['other-password']
    )
    expect(standard_password['value']).to eq(['standard-password'])
    expect(custom_password['value']).to eq(['custom-password'])
    expect(hash['fields'].length).to eq(3)
  end

  it 'updates a standard field that has the label' do
    record.set_field('url', 'https://new.example', 'Admin URL')
    hash = record.to_h

    expect(hash['fields'][2]).to eq(
      'type' => 'url', 'label' => 'Admin URL', 'value' => ['https://new.example']
    )
    expect(hash['custom'].length).to eq(2)
    expect(hash['fields'][0..1]).to eq(
      [
        { 'type' => 'login', 'value' => ['standard-login'] },
        { 'type' => 'password', 'value' => ['standard-password'] }
      ]
    )
  end

  it 'keeps the type of a field that has the label but a different type' do
    record.set_field('password', 'production', 'Environment')
    hash = record.to_h

    expect(hash['custom'][1]).to eq(
      'type' => 'text', 'label' => 'Environment', 'value' => ['production']
    )
    expect(standard_password['value']).to eq(['standard-password'])
    expect(custom_password['value']).to eq(['custom-password'])
    expect(hash['custom'].length).to eq(2)
  end

  it 'searches the standard fields before the custom fields for a label' do
    record.custom << { 'type' => 'url', 'label' => 'Admin URL', 'value' => ['https://custom.example'] }
    record.set_field('url', 'https://new.example', 'Admin URL')
    hash = record.to_h

    expect(hash['fields'][2]['value']).to eq(['https://new.example'])
    expect(hash['custom'].last['value']).to eq(['https://custom.example'])
  end

  it 'keeps an array value as it is for the field that has the label' do
    record.set_field('password', %w[first second], 'Database Password')

    expect(custom_password['value']).to eq(%w[first second])
    expect(standard_password['value']).to eq(['standard-password'])
  end

  it 'treats an empty label as no label' do
    record.set_field('password', 'empty-label-password', '')
    hash = record.to_h

    expect(standard_password).to eq('type' => 'password', 'value' => ['empty-label-password'])
    expect(custom_password['value']).to eq(['custom-password'])
    expect(hash['custom'].length).to eq(2)
  end

  it 'does not change a field of another type that has an empty label' do
    record.fields[0]['label'] = ''
    record.set_field('password', 'empty-label-password', '')
    hash = record.to_h

    expect(hash['fields'][0]).to eq('type' => 'login', 'label' => '', 'value' => ['standard-login'])
    expect(standard_password).to eq('type' => 'password', 'value' => ['empty-label-password'])
    expect(hash['custom'].length).to eq(2)
  end
end
