# Midterm gate 4 / Lab 8: workload rules checked in CI before anything reaches the cluster.
# Complements in-cluster enforcement (Restricted Pod Security + Kyverno). The image rule
# mirrors the Kyverno policy require-approved-images-by-digest (k8s/policy.yaml).
# Run: conftest test --policy policy/k8s --namespace k8s k8s/
package k8s

import rego.v1

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"}

pod_spec := input.spec.template.spec if input.kind in workload_kinds

pod_spec := input.spec if input.kind == "Pod"

containers contains c if {
	some c in pod_spec.containers
}

containers contains c if {
	some c in object.get(pod_spec, "initContainers", [])
}

name := sprintf("%s/%s", [input.kind, input.metadata.name])

deny contains msg if {
	some c in containers
	object.get(c, ["securityContext", "privileged"], false) == true
	msg := sprintf("%s: container %s must not be privileged", [name, c.name])
}

deny contains msg if {
	some c in containers
	object.get(c, ["securityContext", "allowPrivilegeEscalation"], true) != false
	msg := sprintf("%s: container %s must set allowPrivilegeEscalation: false", [name, c.name])
}

deny contains msg if {
	some c in containers
	not "ALL" in object.get(c, ["securityContext", "capabilities", "drop"], [])
	msg := sprintf("%s: container %s must drop ALL capabilities", [name, c.name])
}

deny contains msg if {
	some c in containers
	object.get(c, ["securityContext", "runAsNonRoot"], object.get(pod_spec, ["securityContext", "runAsNonRoot"], false)) != true
	msg := sprintf("%s: container %s must run as non-root", [name, c.name])
}

deny contains msg if {
	some c in containers
	some resource in ["cpu", "memory"]
	object.get(c, ["resources", "limits", resource], null) == null
	msg := sprintf("%s: container %s must set a %s limit", [name, c.name, resource])
}

deny contains msg if {
	some field in ["hostNetwork", "hostPID", "hostIPC"]
	object.get(pod_spec, field, false) == true
	msg := sprintf("%s: %s is not allowed", [name, field])
}

deny contains msg if {
	input.kind == "Service"
	input.spec.type in {"NodePort", "LoadBalancer"}
	msg := sprintf("%s: type %s exposes the service outside the cluster; use ClusterIP", [name, input.spec.type])
}

# Images must come from an approved repository and be referenced by digest, so a
# tag can never be re-pointed at an unscanned image (threat T3).
approved_image_patterns := [
	`^ghcr\.io/ronaldmontgomery/nodegoat-devsecops@sha256:[a-f0-9]{64}$`,
	`^mongo:[0-9][0-9.]*@sha256:[a-f0-9]{64}$`,
]

deny contains msg if {
	some c in containers
	image := object.get(c, "image", "")
	not approved_image(image)
	msg := sprintf("%s: container %s image %q must be an approved repository referenced by @sha256 digest", [name, c.name, image])
}

approved_image(image) if {
	some pattern in approved_image_patterns
	regex.match(pattern, image)
}
