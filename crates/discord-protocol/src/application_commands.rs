//! Unofficial account command indexes; JSON schemas become bounded typed commands.
//! Reference: discord.py-self http.py application_command_index and commands.py.
use crate::{DecodeError, lossy::null_default, permissions::List};
use model::{
	Id,
	application_commands::{
		Command, CommandPermissions, MAX_CATALOG_BYTES, MAX_COMMANDS, MAX_PERMISSION_OVERWRITES,
		valid_catalog,
	},
};
use serde::{
	Deserialize, Deserializer,
	de::{MapAccess, Visitor},
};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet};

/// Wire responses include localization maps and bot metadata that are dropped during decode,
/// so a large 50-bot guild index can exceed the general 4 MiB REST cap while retaining < 4 MiB.
pub const MAX_WIRE: usize = 16 * 1024 * 1024;
/// Raw command entries before filtering out context menus (`type` 2/3), activities (`type` 4),
/// NSFW commands, and out-of-scope entries.
pub const MAX_RAW_COMMANDS: usize = 16_384;

fn chat_input() -> u8 {
	1
}
fn null_chat_input<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
	Ok(Option::<u8>::deserialize(d)?.unwrap_or(1))
}

#[derive(Deserialize)]
struct Bits(#[serde(deserialize_with = "crate::permissions::bits")] u128);

#[derive(Default, Deserialize)]
struct Permissions {
	#[serde(default)]
	user: Option<bool>,
	#[serde(default, deserialize_with = "permission_map")]
	roles: BTreeMap<Id, bool>,
	#[serde(default, deserialize_with = "permission_map")]
	channels: BTreeMap<Id, bool>,
}
impl Permissions {
	fn checked(self) -> Result<CommandPermissions, DecodeError> {
		let permissions = CommandPermissions {
			user: self.user,
			roles: self.roles,
			channels: self.channels,
		};
		permissions
			.valid()
			.then_some(permissions)
			.ok_or(DecodeError)
	}
}
fn permission_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Id, bool>, D::Error> {
	struct PermissionMap;
	impl<'de> Visitor<'de> for PermissionMap {
		type Value = BTreeMap<Id, bool>;
		fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
			f.write_str("bounded command permission overrides")
		}
		fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
			Ok(BTreeMap::new())
		}
		fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
			Ok(BTreeMap::new())
		}
		fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
			d.deserialize_map(self)
		}
		fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
			let mut permissions = BTreeMap::new();
			while let Some((id, allowed)) = map.next_entry()? {
				if permissions.len() == MAX_PERMISSION_OVERWRITES
					|| permissions.insert(id, allowed).is_some()
				{
					return Err(serde::de::Error::custom(
						"Invalid command permission overrides",
					));
				}
			}
			Ok(permissions)
		}
	}
	d.deserialize_option(PermissionMap)
}

#[derive(Deserialize)]
struct AppIdOnly {
	id: Id,
}
#[derive(Deserialize)]
struct Application {
	id: Id,
	#[serde(default, deserialize_with = "null_default")]
	name: String,
	#[serde(default)]
	icon: Option<String>,
	#[serde(default)]
	permissions: Option<Permissions>,
}
#[derive(Deserialize)]
struct Index {
	application_commands: List<Box<RawValue>, MAX_RAW_COMMANDS>,
	#[serde(default)]
	applications: Option<List<Box<RawValue>, MAX_RAW_COMMANDS>>,
}
#[derive(Deserialize)]
struct KindOnly {
	#[serde(
		rename = "type",
		default = "chat_input",
		deserialize_with = "null_chat_input"
	)]
	kind: u8,
}
#[derive(Deserialize)]
struct Header {
	#[serde(default)]
	guild_id: Option<Id>,
	#[serde(default)]
	contexts: Option<List<u8, 8>>,
	#[serde(default)]
	dm_permission: Option<bool>,
	#[serde(default, deserialize_with = "null_default")]
	nsfw: bool,
	#[serde(default)]
	default_member_permissions: Option<Bits>,
	#[serde(default)]
	permissions: Option<Permissions>,
}

pub fn decode(bytes: &[u8], guild: Option<Id>) -> Result<Vec<Command>, DecodeError> {
	if bytes.len() > MAX_WIRE {
		return Err(DecodeError);
	}
	let index: Index = serde_json::from_slice(bytes).map_err(|_| DecodeError)?;
	let mut applications = BTreeMap::new();
	let mut blocked_apps = BTreeSet::new();
	let mut application_bytes = 0;
	for raw in index.applications.unwrap_or_default().0 {
		let application = match serde_json::from_str::<Application>(raw.get()) {
			Ok(application) => application,
			Err(_) => {
				if let Ok(id_only) = serde_json::from_str::<AppIdOnly>(raw.get()) {
					blocked_apps.insert(id_only.id);
				}
				continue;
			}
		};
		let Ok(permissions) = application.permissions.unwrap_or_default().checked() else {
			blocked_apps.insert(application.id);
			continue;
		};
		let mut name: String = application
			.name
			.chars()
			.filter(|c| !c.is_control())
			.take(100)
			.collect();
		if name.is_empty() {
			name = application.id.to_string();
		}
		let entry_bytes = name.capacity()
			+ application.icon.as_ref().map_or(0, String::capacity)
			+ permissions.bytes()
			+ 512;
		if application_bytes + entry_bytes > MAX_CATALOG_BYTES {
			blocked_apps.insert(application.id);
			continue;
		}
		if let std::collections::btree_map::Entry::Vacant(slot) = applications.entry(application.id)
		{
			application_bytes += entry_bytes;
			slot.insert((
				name,
				application
					.icon
					.filter(|hash| model::valid_avatar_hash(hash)),
				permissions,
			));
		}
	}
	let mut commands = Vec::new();
	let mut seen_ids = BTreeSet::new();
	let mut command_bytes = 0;
	let mut rejected = 0usize;
	for raw in index.application_commands.0 {
		let Ok(kind_only) = serde_json::from_str::<KindOnly>(raw.get()) else {
			rejected += 1;
			continue;
		};
		if kind_only.kind != 1 {
			continue;
		}
		let Ok(header) = serde_json::from_str::<Header>(raw.get()) else {
			rejected += 1;
			continue;
		};
		// Account/channel age eligibility is not represented by this client yet.
		if header.nsfw
			|| header.guild_id.is_some_and(|id| Some(id) != guild)
			|| header
				.contexts
				.as_ref()
				.is_some_and(|contexts| !contexts.0.contains(&u8::from(guild.is_none())))
			|| (guild.is_none() && header.dm_permission == Some(false))
		{
			continue;
		}
		let Ok(mut command) = serde_json::from_str::<Command>(raw.get()) else {
			rejected += 1;
			continue;
		};
		if blocked_apps.contains(&command.application_id) {
			rejected += 1;
			continue;
		}
		let Ok(permissions) = header.permissions.unwrap_or_default().checked() else {
			rejected += 1;
			continue;
		};
		command.kind = 1;
		command.default_member_permissions = header.default_member_permissions.map(|bits| bits.0);
		command.permissions = permissions;
		if let Some((name, icon, app_permissions)) = applications.get(&command.application_id) {
			command.application_name = name.clone();
			command.application_icon = icon.clone();
			command.application_permissions = app_permissions.clone();
		} else {
			command.application_name = command.application_id.to_string();
		}
		if !command.valid() {
			rejected += 1;
			continue;
		}
		if !seen_ids.insert(command.id) {
			continue;
		}
		let size = command.bytes();
		if commands.len() >= MAX_COMMANDS {
			break;
		}
		if command_bytes + size > MAX_CATALOG_BYTES {
			if commands.is_empty() {
				rejected += 1;
			}
			continue;
		}
		command_bytes += size;
		commands.push(command);
	}
	if commands.is_empty() && rejected > 0 {
		return Err(DecodeError);
	}
	if !valid_catalog(&commands) {
		return Err(DecodeError);
	}
	commands.shrink_to_fit();
	Ok(commands)
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn tolerates_discord_index_quirks_nulls_multiline_and_large_subcommand_trees() {
		let choices: Vec<_> = (0..20)
			.map(|i| {
				json!({
					"name": format!("Preset choice {i:02} with descriptive label"),
					"value": format!("preset_value_{i:02}_identifier")
				})
			})
			.collect();
		let subcommands: Vec<_> = (0..18)
			.map(|s| {
				let opts: Vec<_> = (0..4)
					.map(|o| {
						json!({
							"type": 3,
							"name": format!("opt_{o}"),
							"description": "Option\nwith newline",
							"required": o == 0,
							"choices": choices
						})
					})
					.collect();
				json!({
					"type": 1,
					"name": format!("sub_{s}"),
					"description": "Subcommand\tdescription",
					"options": opts
				})
			})
			.collect();
		let payload = serde_json::to_vec(&json!({
			"applications": [
				{
					"id": "100",
					"name": "Quirky\nBot",
					"icon": null,
					"permissions": {"user": null, "roles": null, "channels": null}
				},
				{
					"id": "200",
					"name": "LargeBot"
				}
			],
			"application_commands": [
				{
					"id": "101",
					"version": "1",
					"application_id": "100",
					"name": "quirky",
					"description": "",
					"nsfw": null,
					"contexts": [0, 1, 2, 3],
					"integration_types": [0, 1, 2],
					"permissions": {"roles": null, "channels": null},
					"options": [
						{
							"type": 3,
							"name": "x".repeat(64),
							"description": "Line 1\nLine 2",
							"required": null,
							"autocomplete": null,
							"options": null,
							"choices": [{"name": "Empty", "value": ""}, {"name": "Val", "value": "v"}],
							"channel_types": null
						},
						{
							"type": 4,
							"name": "count",
							"description": "Count",
							"autocomplete": true,
							"choices": [{"name": "One", "value": 1.0}]
						}
					]
				},
				{
					"type": 1,
					"id": "102",
					"version": "1",
					"application_id": "100",
					"name": "emptygroup",
					"description": "Has empty group",
					"options": [{"type": 2, "name": "grp", "description": "Empty", "options": []}]
				},
				{
					"type": 1,
					"id": "201",
					"version": "1",
					"application_id": "200",
					"name": "mega",
					"description": "Large subcommand tree",
					"options": subcommands
				}
			]
		}))
		.unwrap();
		let commands = decode(&payload, Some(Id(99))).unwrap();
		assert_eq!(commands.len(), 3);
		assert_eq!(commands[0].application_name, "QuirkyBot");
		assert_eq!(commands[2].name, "mega");
	}

	#[test]
	fn skips_only_malformed_commands_and_blocked_apps_without_dropping_valid_bots() {
		let too_many_roles: serde_json::Map<_, _> =
			(1..=101).map(|id| (id.to_string(), json!(true))).collect();
		let payload = serde_json::to_vec(&json!({
			"applications": [
				{"id": "10", "name": "HealthyBot"},
				{"id": "20", "name": "BrokenPermsApp", "permissions": {"roles": too_many_roles}}
			],
			"application_commands": [
				{
					"type": 1,
					"id": "1001",
					"version": "1",
					"application_id": "10",
					"name": "ping",
					"description": "Pong"
				},
				{
					"type": 1,
					"id": "2001",
					"version": "1",
					"application_id": "20",
					"name": "secret",
					"description": "Must be dropped when app permissions fail"
				},
				{
					"type": 1,
					"id": "3001",
					"version": "1",
					"application_id": "10",
					"name": "bad_option",
					"description": "Unknown option type",
					"options": [{"type": 99, "name": "future", "description": "Future"}]
				},
				{
					"type": 1,
					"id": "bad-id",
					"version": "1",
					"application_id": "10",
					"name": "bad_json",
					"description": "Invalid id"
				}
			]
		}))
		.unwrap();
		let commands = decode(&payload, Some(Id(50))).unwrap();
		assert_eq!(commands.len(), 1);
		assert_eq!(commands[0].name, "ping");

		let all_bad = serde_json::to_vec(&json!({
			"application_commands": [{"type": 1, "id": "bad", "name": "broken"}]
		}))
		.unwrap();
		assert!(decode(&all_bad, Some(Id(50))).is_err());
	}

	#[test]
	fn caps_huge_multi_bot_catalog_and_allows_many_non_slash_entries() {
		let mut entries = vec![json!({"type": 2}); 2500];
		entries.push(json!({
			"type": 1,
			"id": "555",
			"version": "1",
			"application_id": "77",
			"name": "status",
			"description": "Healthy command after 2500 context commands"
		}));
		let payload = serde_json::to_vec(&json!({"application_commands": entries})).unwrap();
		let commands = decode(&payload, Some(Id(1))).unwrap();
		assert_eq!(commands.len(), 1);
		assert_eq!(commands[0].name, "status");
	}
}
