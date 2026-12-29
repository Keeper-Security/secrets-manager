#!/usr/bin/env ruby

# CRUD Operations Example - Create, Read, Update, and Delete secrets

require 'keeper_secrets_manager'

# Initialize from saved configuration file
secrets_manager = KeeperSecretsManager.from_file('keeper_config.json')

puts '=== CRUD Operations Example ==='

# 1. CREATE - Add a new secret
puts "\n1. Creating a new secret..."
begin
  # Create a login record
  new_record = {
    type: 'login',
    title: "Test Login #{Time.now.strftime('%Y%m%d_%H%M%S')}",
    fields: [
      { type: 'login', value: ['testuser@example.com'] },
      { type: 'password', value: [KeeperSecretsManager::Utils.generate_password(length: 32)] },
      { type: 'url', value: ['https://example.com'] }
    ],
    custom: [
      { type: 'text', label: 'Environment', value: ['Testing'] }
    ],
    notes: 'Created via Ruby SDK example'
  }

  # Get the first available folder for creating the record
  folders = secrets_manager.get_folders
  folder_uid = folders.first&.uid
  raise 'No folders available. Please create a folder in your vault first.' unless folder_uid

  options = KeeperSecretsManager::Dto::CreateOptions.new(folder_uid: folder_uid)
  record_uid = secrets_manager.create_secret_with_options(options, new_record, folders: folders)

  puts "✓ Created record with UID: #{record_uid}"
  puts "  Folder: #{folder_uid}"

  # 2. READ - Retrieve the created secret
  puts "\n2. Reading the secret..."
  secret = secrets_manager.get_secrets([record_uid]).first
  puts "✓ Retrieved: #{secret.title}"
  puts "  Login: #{secret.login}"
  puts "  URL: #{secret.url}"
  puts "  Custom field: #{secret.custom.first['value']}" if secret.custom.any?

  # 3. UPDATE - Modify the secret
  puts "\n3. Updating the secret..."

  # Update specific fields
  secret.password = KeeperSecretsManager::Utils.generate_password(length: 40) # New password
  secret.url = 'https://updated-example.com'
  secret.notes = "Updated on #{Time.now}"

  # Add a new custom field
  secret.custom ||= []
  secret.custom << {
    'type' => 'text',
    'label' => 'Last Updated',
    'value' => [Time.now.to_s]
  }

  # Save the updates
  secrets_manager.update_secret(secret)
  puts '✓ Updated successfully'

  # Verify the update
  updated = secrets_manager.get_secrets([record_uid]).first
  puts "  New URL: #{updated.url}"
  puts "  Notes: #{updated.notes}"

  # 3.5. Advanced Update - Password Rotation with Transaction Type
  puts "\n3.5. Password rotation with transaction type..."
  begin
    # Get a fresh copy of the record
    secret = secrets_manager.get_secrets([record_uid]).first

    # Generate new password
    new_password = KeeperSecretsManager::Utils.generate_password(length: 32)
    secret.password = new_password

    # Update with rotation transaction type
    update_options = KeeperSecretsManager::Dto::UpdateOptions.new(
      transaction_type: 'rotation'
    )

    # A transaction type stages the update. Finalize it, or the record stays staged.
    secrets_manager.update_secret_with_options(secret, update_options)
    secrets_manager.complete_transaction(record_uid)
    puts '✓ Staged the password rotation and finalized it'

  rescue StandardError => e
    puts "✗ Error: #{e.message}"
  end

  # 3.6. Advanced Update - Remove File Links
  puts "\n3.6. Removing file attachments (if any)..."
  begin
    # Refresh the record
    secret = secrets_manager.get_secrets([record_uid]).first

    if secret.files && secret.files.any?
      # Find files to remove (e.g., files starting with "old_")
      file_uids_to_remove = secret.files
        .select { |f| f['name'] =~ /^old_/ }
        .map { |f| f['fileUid'] }

      if file_uids_to_remove.any?
        update_options = KeeperSecretsManager::Dto::UpdateOptions.new(
          links_to_remove: file_uids_to_remove
        )

        secrets_manager.update_secret_with_options(secret, update_options)
        puts "✓ Removed #{file_uids_to_remove.length} file link(s)"
      else
        puts "  (No old files to remove)"
      end
    else
      puts "  (No files attached to record)"
    end

  rescue StandardError => e
    puts "✗ Error: #{e.message}"
  end

  # 3.7. save() with and without a transaction type
  puts "\n3.7. Save with and without a transaction type..."
  begin
    secret = secrets_manager.get_secrets([record_uid]).first
    secret.notes = "Saved without finalizing on #{Time.now}"

    # save() without a transaction type applies the update immediately
    secrets_manager.save(secret)
    puts '✓ Saved; the update applies immediately'

    # Re-fetch before second save; the object is stale after the first save
    secret = secrets_manager.get_secrets([record_uid]).first
    # save() with transaction_type stages the update; the caller finalizes or rolls it back
    secret.notes = "Staged rotation on #{Time.now}"
    secrets_manager.save(secret, transaction_type: 'rotation')
    puts '✓ Staged rotation'

    # Roll back the staged update
    secrets_manager.complete_transaction(record_uid, rollback: true)
    puts '✓ Rolled back the staged rotation'
  rescue StandardError => e
    puts "✗ Error: #{e.message}"
  end

  # 4. DELETE - Remove the secret
  puts "\n4. Deleting the secret..."
  puts 'Press Enter to delete the test record...'
  gets

  secrets_manager.delete_secret(record_uid)
  puts "✓ Deleted record: #{record_uid}"

  # Verify deletion — get_secrets returns nil for a deleted record, it does not raise
  deleted = secrets_manager.get_secrets([record_uid]).first
  if deleted.nil?
    puts '✓ Confirmed: Record no longer exists'
  else
    puts '✗ Record still exists!'
  end
rescue StandardError => e
  puts "Error: #{e.message}"
  puts 'Make sure you have write permissions in your vault'
end

# Batch operations example
puts "\n=== Batch Operations ==="
puts '1. Create multiple records at once'
puts '2. Update multiple records'
puts '3. Delete multiple records'
puts '(See documentation for batch operation examples)'

# Tips
puts "\n=== Tips ==="
puts '- Always handle errors when creating/updating/deleting'
puts '- Use CreateOptions with folder_uid to specify where to create records'
puts '- Check permissions if operations fail'
puts '- Use batch operations for better performance with multiple records'
puts '- Generate secure passwords with KeeperSecretsManager::Utils.generate_password'
puts "\n# Example with specific folder:"
puts "options = KeeperSecretsManager::Dto::CreateOptions.new(folder_uid: 'YOUR_FOLDER_UID')"
puts 'record_uid = secrets_manager.create_secret(record_data, options)'
