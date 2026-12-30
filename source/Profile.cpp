/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <aws/crt/Profile.h>

#include <aws/common/byte_buf.h>
#include <aws/common/hash_table.h>
#include <aws/common/string.h>
#include <aws/sdkutils/aws_profile.h>

namespace Aws
{
    namespace Crt
    {
        namespace
        {
            enum aws_profile_source_type ToProfileSourceType(ProfileSourceType source) noexcept
            {
                return source == ProfileSourceType::Config ? AWS_PST_CONFIG : AWS_PST_CREDENTIALS;
            }

            enum aws_profile_section_type ToProfileSectionType(ProfileSectionType type) noexcept
            {
                switch (type)
                {
                    case ProfileSectionType::SsoSession:
                        return AWS_PROFILE_SECTION_TYPE_SSO_SESSION;
                    case ProfileSectionType::Services:
                        return AWS_PROFILE_SECTION_TYPE_SERVICES;
                    case ProfileSectionType::Profile:
                    default:
                        return AWS_PROFILE_SECTION_TYPE_PROFILE;
                }
            }

            String ToString(ByteCursor value)
            {
                return value.ptr ? String(reinterpret_cast<const char *>(value.ptr), value.len) : String();
            }

            String CopyString(const aws_string *value, Allocator *allocator)
            {
                String result{StlAllocator<char>(allocator)};
                if (value)
                {
                    result.assign(reinterpret_cast<const char *>(aws_string_bytes(value)), value->len);
                }
                return result;
            }
        } // namespace

        ProfileCollectionConfig::ProfileCollectionConfig() noexcept
            : ConfigFileNameOverride{0, nullptr}, CredentialsFileNameOverride{0, nullptr}
        {
        }

        Profile::Profile(const aws_profile *profile) : m_name(CopyString(aws_profile_get_name(profile), ApiAllocator()))
        {
            const aws_hash_table *properties = aws_profile_get_properties(profile);
            for (aws_hash_iter iter = aws_hash_iter_begin(properties); !aws_hash_iter_done(&iter);
                 aws_hash_iter_next(&iter))
            {
                const auto *property = static_cast<const aws_profile_property *>(iter.element.value);
                String name = CopyString(static_cast<const aws_string *>(iter.element.key), ApiAllocator());

                Map<String, String> subProperties;
                const aws_hash_table *subTable = aws_profile_property_get_sub_properties(property);
                for (aws_hash_iter subIter = aws_hash_iter_begin(subTable); !aws_hash_iter_done(&subIter);
                     aws_hash_iter_next(&subIter))
                {
                    subProperties.emplace(
                        CopyString(static_cast<const aws_string *>(subIter.element.key), ApiAllocator()),
                        CopyString(static_cast<const aws_string *>(subIter.element.value), ApiAllocator()));
                }
                if (!subProperties.empty())
                {
                    m_subProperties.emplace(name, std::move(subProperties));
                }

                m_properties.emplace(
                    std::move(name), CopyString(aws_profile_property_get_value(property), ApiAllocator()));
            }
        }

        const String &Profile::GetName() const noexcept
        {
            return m_name;
        }

        bool Profile::HasProperty(ByteCursor name) const noexcept
        {
            return m_properties.find(ToString(name)) != m_properties.end();
        }

        Optional<String> Profile::GetProperty(ByteCursor name) const noexcept
        {
            const auto property = m_properties.find(ToString(name));
            if (property == m_properties.end())
            {
                return {};
            }

            return property->second;
        }

        Optional<String> Profile::GetSubProperty(ByteCursor propertyName, ByteCursor subPropertyName) const noexcept
        {
            const auto subProperties = m_subProperties.find(ToString(propertyName));
            if (subProperties == m_subProperties.end())
            {
                return {};
            }

            const auto value = subProperties->second.find(ToString(subPropertyName));
            if (value == subProperties->second.end())
            {
                return {};
            }

            return value->second;
        }

        const Map<String, String> &Profile::GetProperties() const noexcept
        {
            return m_properties;
        }

        Map<String, String> Profile::GetSubProperties(ByteCursor propertyName) const
        {
            const auto subProperties = m_subProperties.find(ToString(propertyName));
            return subProperties == m_subProperties.end() ? Map<String, String>{} : subProperties->second;
        }

        ProfileCollection::ProfileCollection(aws_profile_collection *collection) noexcept
            : m_collection(collection, aws_profile_collection_release)
        {
        }

        std::shared_ptr<ProfileCollection> ProfileCollection::CreateFromFile(
            ByteCursor filePath,
            ProfileSourceType source,
            Allocator *allocator) noexcept
        {
            aws_string *path = aws_string_new_from_cursor(allocator, &filePath);
            if (!path)
            {
                return nullptr;
            }

            aws_profile_collection *collection =
                aws_profile_collection_new_from_file(allocator, path, ToProfileSourceType(source));
            aws_string_destroy(path);
            return collection ? MakeShared<ProfileCollection>(allocator, collection) : nullptr;
        }

        std::shared_ptr<ProfileCollection> ProfileCollection::CreateFromFiles(
            const ProfileCollectionConfig &config,
            Allocator *allocator) noexcept
        {
            const ByteCursor *configOverride =
                config.ConfigFileNameOverride.ptr ? &config.ConfigFileNameOverride : nullptr;
            const ByteCursor *credentialsOverride =
                config.CredentialsFileNameOverride.ptr ? &config.CredentialsFileNameOverride : nullptr;

            aws_string *configPath = aws_get_config_file_path(allocator, configOverride);
            aws_string *credentialsPath = aws_get_credentials_file_path(allocator, credentialsOverride);
            aws_profile_collection *configProfiles =
                configPath ? aws_profile_collection_new_from_file(allocator, configPath, AWS_PST_CONFIG) : nullptr;
            aws_profile_collection *credentialsProfiles =
                credentialsPath ? aws_profile_collection_new_from_file(allocator, credentialsPath, AWS_PST_CREDENTIALS)
                                : nullptr;
            aws_profile_collection *merged =
                aws_profile_collection_new_from_merge(allocator, configProfiles, credentialsProfiles);

            aws_profile_collection_release(configProfiles);
            aws_profile_collection_release(credentialsProfiles);
            aws_string_destroy(configPath);
            aws_string_destroy(credentialsPath);

            return merged ? MakeShared<ProfileCollection>(allocator, merged) : nullptr;
        }

        std::shared_ptr<ProfileCollection> ProfileCollection::CreateFromBuffer(
            ByteCursor contents,
            ProfileSourceType source,
            Allocator *allocator) noexcept
        {
            aws_byte_buf buffer = aws_byte_buf_from_array(contents.ptr, contents.len);
            aws_profile_collection *collection =
                aws_profile_collection_new_from_buffer(allocator, &buffer, ToProfileSourceType(source));
            return collection ? MakeShared<ProfileCollection>(allocator, collection) : nullptr;
        }

        std::shared_ptr<ProfileCollection> ProfileCollection::CreateFromMerge(
            const std::shared_ptr<ProfileCollection> &config,
            const std::shared_ptr<ProfileCollection> &credentials,
            Allocator *allocator) noexcept
        {
            aws_profile_collection *merged = aws_profile_collection_new_from_merge(
                allocator,
                config ? config->GetUnderlyingHandle() : nullptr,
                credentials ? credentials->GetUnderlyingHandle() : nullptr);
            return merged ? MakeShared<ProfileCollection>(allocator, merged) : nullptr;
        }

        Optional<Profile> ProfileCollection::GetProfile(ByteCursor name) const noexcept
        {
            return GetSection(ProfileSectionType::Profile, name);
        }

        Optional<Profile> ProfileCollection::GetSection(ProfileSectionType type, ByteCursor name) const noexcept
        {
            aws_string *sectionName = aws_string_new_from_cursor(ApiAllocator(), &name);
            if (!sectionName)
            {
                return {};
            }

            const aws_profile *section =
                aws_profile_collection_get_section(m_collection.get(), ToProfileSectionType(type), sectionName);
            aws_string_destroy(sectionName);
            if (!section)
            {
                return {};
            }

            return Profile(section);
        }

        Vector<Profile> ProfileCollection::GetSections(ProfileSectionType type) const
        {
            Vector<Profile> sections;
            const aws_hash_table *table =
                aws_profile_collection_get_sections(m_collection.get(), ToProfileSectionType(type));
            if (!table)
            {
                return sections;
            }

            for (aws_hash_iter iter = aws_hash_iter_begin(table); !aws_hash_iter_done(&iter); aws_hash_iter_next(&iter))
            {
                sections.push_back(Profile(static_cast<const aws_profile *>(iter.element.value)));
            }
            return sections;
        }

        String ProfileCollection::ResolveProfileName(ByteCursor overrideName, Allocator *allocator) noexcept
        {
            const ByteCursor *overrideCursor = overrideName.ptr ? &overrideName : nullptr;
            aws_string *profileName = aws_get_profile_name(allocator, overrideCursor);
            String result = CopyString(profileName, allocator);
            aws_string_destroy(profileName);
            return result;
        }
    } // namespace Crt
} // namespace Aws
