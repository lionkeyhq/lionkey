package core

// LocalApprovalRequest contains the security-relevant action recorded by the
// requesting machine. Items are ID/label pairs and may be in any order.
type LocalApprovalRequest struct {
	Kind     string      `json:"kind"`
	TargetID string      `json:"target_id"`
	Items    [][2]string `json:"items,omitempty"`
	Labels   []string    `json:"labels,omitempty"`
}

// ApprovalTextMatchesLocalRequest compares a canonical approval to a locally
// recorded action. Signature, trust, freshness and requester checks remain the
// caller's responsibility.
func ApprovalTextMatchesLocalRequest(text string, request LocalApprovalRequest) bool {
	header, fields, err := ParseCanonical(text)
	if err != nil || (header != ApprovalHeader && header != ApprovalHeaderV2) || fields["kind"] != request.Kind || fields["target"] != request.TargetID || request.TargetID == "" {
		return false
	}
	switch request.Kind {
	case "revoke-machine":
		return len(request.Items) == 0 && len(request.Labels) == 0
	case "grant":
		items, err := ParseItems(fields["items"])
		if err != nil {
			return false
		}
		if request.Labels != nil {
			if len(items) != len(request.Labels) {
				return false
			}
			counts := make(map[string]int, len(request.Labels))
			for _, label := range request.Labels {
				counts[label]++
			}
			for _, item := range items {
				counts[item[1]]--
				if counts[item[1]] < 0 {
					return false
				}
			}
		}
		if request.Items == nil {
			return request.Labels != nil
		}
		if len(items) != len(request.Items) {
			return false
		}
		wanted := make(map[string]string, len(request.Items))
		for _, item := range request.Items {
			if _, exists := wanted[item[0]]; exists {
				return false
			}
			wanted[item[0]] = item[1]
		}
		for _, item := range items {
			label, exists := wanted[item[0]]
			if !exists || label != item[1] {
				return false
			}
		}
		return true
	default:
		return false
	}
}
