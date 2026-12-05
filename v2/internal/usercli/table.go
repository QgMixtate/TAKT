package usercli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode"
)

func safeCell(v any) string {
	if v == nil {
		return "—" // стенд №14: «unknown» читалось как «неизвестно», а значит «нет»
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, fmt.Sprint(v))
}
func render(w io.Writer, raw []byte, operation, format string) error {
	if format == "json" {
		_, e := fmt.Fprintln(w, string(raw))
		return e
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil {
		return fail(5, "INVALID_RESPONSE")
	}
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	write := func(values ...any) {
		cells := make([]string, len(values))
		for i, v := range values {
			cells[i] = safeCell(v)
		}
		fmt.Fprintln(table, strings.Join(cells, "\t"))
	}
	switch {
	case strings.HasPrefix(operation, "assets "):
		write("ASSET_UID", "HOSTNAME", "FRESHNESS")
		items, _ := object["items"].([]any)
		if !strings.HasSuffix(operation, "list") {
			items = []any{object}
		}
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["asset_uid"], row["observed_hostname"], row["freshness"])
			}
		}
	case operation == "segment list":
		write("NETWORK_ID", "CIDR", "NAME", "SITE", "COLLECTOR", "ORIGIN", "ACTIVE", "STALE", "PRESENT", "REVISION")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["network_id"], row["cidr"], row["name"], row["site_name"], row["collector_id"], row["origin"], row["active"], row["stale"], row["present_hosts"], row["revision"])
			}
		}
	case operation == "segment proposals":
		write("PROPOSAL_ID", "CIDR", "REASON", "VIA", "SITE", "COLLECTOR", "STATE", "LAST_REPORTED", "REVISION")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["proposal_id"], row["cidr"], row["reason"], row["via"], row["site_name"], row["collector_id"], row["state"], row["last_reported"], row["revision"])
			}
		}
	case operation == "device list":
		write("IP", "PTR", "KIND", "PORTS", "SEGMENT", "SITE", "DISPOSITION", "ASSET", "SYSTEMS", "LAST_SEEN")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["ip"], row["ptr_name"], row["kind"], row["ports"], row["network_name"], row["site_name"], row["disposition"], row["asset_uid"], row["systems"], row["last_seen"])
			}
		}
	case strings.HasPrefix(operation, "device "):
		write("IP", "RESULT", "CODE", "TARGET", "ASSET", "INSTALL")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["ip"], row["result"], row["code"], row["target_id"], row["asset_uid"], row["install_id"])
			}
		}
	case operation == "install list":
		write("INSTALL_ID", "IP", "KIND", "SITE", "STATE", "STEP", "PROBLEM", "AGENT_SOURCE", "REQUESTED_AT")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["install_id"], row["ip"], row["kind"], row["site_name"], row["state"], row["step"], row["problem"], row["agent_source_id"], row["requested_at"])
			}
		}
	case operation == "install cancel":
		write("INSTALL_ID", "STATE")
		write(object["install_id"], object["state"])
	case operation == "discovery runs":
		write("RUN_ID", "CIDR", "RANGE", "SITE", "TRIGGER", "STATE", "REQUESTED_AT", "FOUND", "NEW", "MISSING")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				rng := any(nil)
				if row["range_from"] != nil {
					rng = fmt.Sprint(row["range_from"], "-", row["range_to"])
				}
				write(row["run_id"], row["cidr"], rng, row["site_name"], row["trigger"], row["state"], row["requested_at"], row["found"], row["new_hosts"], row["missing"])
			}
		}
	case operation == "discovery scan":
		write("RUN_ID", "SEGMENT", "CIDR", "FROM", "TO", "ADDRESSES", "STATE")
		write(object["run_id"], object["network_name"], object["cidr"], object["range_from"], object["range_to"], object["addresses"], object["state"])
	case operation == "discovery scan-all":
		write("SEGMENTS", "QUEUED", "BUSY")
		write(object["segments"], object["queued"], object["busy"])
	case operation == "discovery schedule":
		write("SITE", "MINUTES", "ACTIVE", "SEGMENTS", "REVISION")
		write(object["site_name"], object["schedule_minutes"], object["active"], object["segments"], object["revision"])
	case strings.HasPrefix(operation, "segment "):
		write("NETWORK_IDS", "DONE")
		write(object["network_ids"], object["done"])
	case strings.HasPrefix(operation, "site "):
		write("SITE_ID", "NAME", "FALLBACK", "COLLECTORS", "AGENTS", "ASSETS", "NETWORKS", "REVISION", "BLOCKERS")
		items, _ := object["items"].([]any)
		if operation != "site list" {
			items = []any{object}
		}
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["site_id"], row["name"], row["fallback_name"], row["collectors"], row["agents"], row["assets"], row["networks"], row["revision"], row["blockers"])
			}
		}
	case strings.HasPrefix(operation, "sources "):
		write("SOURCE_ID", "KIND", "STATE", "LAST_CONTACT", "LAST_INVENTORY")
		items, _ := object["items"].([]any)
		if !strings.HasSuffix(operation, "list") {
			items = []any{object}
		}
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["source_id"], row["source_kind"], row["state"], row["last_contact_at"], row["last_successful_inventory_at"])
			}
		}
	case operation == "warehouse units":
		write("UNIT_ID", "ITEM", "SERIAL", "INVENTORY_NO", "STATE", "LOCATION_ID", "HOLDER_ID", "ASSET_UID")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["unit_id"], row["item_name"], row["serial"], row["inventory_no"], row["state"], row["location_id"], row["holder_id"], row["asset_uid"])
			}
		}
	case operation == "warehouse stock":
		write("ITEM", "LOCATION_ID", "QUANTITY", "RESERVED", "UNIT")
		items, _ := object["items"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["item_name"], row["location_id"], row["quantity"], row["reserved"], row["unit"])
			}
		}
	case operation == "warehouse movements", operation == "warehouse act", operation == "warehouse move":
		write("ACT_NO", "KIND", "OCCURRED_AT", "BASIS", "MOVEMENT_ID")
		items, _ := object["items"].([]any)
		if operation != "warehouse movements" {
			items = []any{object}
		}
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["act_no"], row["kind"], row["occurred_at"], row["basis"], row["movement_id"])
			}
		}
	case operation == "warehouse verify":
		write("ITEM_ID", "LOCATION_ID", "STOCK", "JOURNAL")
		items, _ := object["discrepancies"].([]any)
		for _, item := range items {
			if row, ok := item.(map[string]any); ok {
				write(row["item_id"], row["location_id"], row["stock"], row["journal"])
			}
		}
	case strings.HasPrefix(operation, "profiles "):
		config, _ := object["config"].(map[string]any)
		write("SOURCE_ID", "DESIRED", "APPLIED", "HEARTBEAT_SECONDS", "INVENTORY_SECONDS")
		write(object["source_id"], config["profile_revision"], object["applied_revision"], config["heartbeat_seconds"], config["inventory_seconds"])
	case operation == "diagnostics":
		write("ALERT", "SEVERITY", "SOURCE_ID")
		alerts, _ := object["alerts"].([]any)
		for _, item := range alerts {
			if row, ok := item.(map[string]any); ok {
				write(row["code"], row["severity"], row["source_id"])
			}
		}
	case operation == "status":
		write("STATUS")
		write(object["status"])
	default:
		return fail(2, "TABLE_OUTPUT_NOT_SUPPORTED_FOR_COMMAND")
	}
	if cursor, ok := object["next_cursor"].(string); ok {
		write("NEXT_CURSOR", cursor)
	}
	return table.Flush()
}
