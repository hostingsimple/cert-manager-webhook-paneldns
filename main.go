package main

import (
	"os"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"

	"github.com/hostingsimple/cert-manager-webhook-paneldns/solver"
)

// defaultGroupName is the API group the webhook serves when GROUP_NAME is unset.
// Issuers reference it as webhook.groupName; the Helm chart sets GROUP_NAME from
// its groupName value so the APIService and the server always agree.
const defaultGroupName = "acme.paneldns.com"

func main() {
	groupName := os.Getenv("GROUP_NAME")
	if groupName == "" {
		groupName = defaultGroupName
	}
	cmd.RunWebhookServer(groupName, solver.New(nil))
}
