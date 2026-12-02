package k8s_test

import rego.v1

import data.k8s

app_image := "ghcr.io/ronaldmontgomery/nodegoat-devsecops@sha256:660e6eac2d4844238bdd11f0b9aab2dbffb0e58a9876d727bba20f022067994b"

good_container := {
	"name": "app",
	"image": app_image,
	"securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}},
	"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
}

deployment(container, pod_extra) := {
	"kind": "Deployment",
	"metadata": {"name": "app"},
	"spec": {"template": {"spec": object.union(
		{"securityContext": {"runAsNonRoot": true}, "containers": [container]},
		pod_extra,
	)}},
}

test_compliant_deployment_allowed if {
	count(k8s.deny) == 0 with input as deployment(good_container, {})
}

test_privileged_denied if {
	c := object.union(good_container, {"securityContext": {"privileged": true, "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}})
	k8s.deny["Deployment/app: container app must not be privileged"] with input as deployment(c, {})
}

test_missing_limits_denied if {
	k8s.deny["Deployment/app: container app must set a memory limit"] with input as deployment(object.remove(good_container, ["resources"]), {})
}

test_root_denied if {
	k8s.deny["Deployment/app: container app must run as non-root"] with input as deployment(good_container, {"securityContext": {"runAsNonRoot": false}})
}

test_host_network_denied if {
	k8s.deny["Deployment/app: hostNetwork is not allowed"] with input as deployment(good_container, {"hostNetwork": true})
}

test_nodeport_denied if {
	count(k8s.deny) == 1 with input as {"kind": "Service", "metadata": {"name": "app"}, "spec": {"type": "NodePort"}}
}

test_pinned_mongo_allowed if {
	c := object.union(good_container, {"image": "mongo:8.0@sha256:479e85ced54ffb8a40dade1dcde2da2a9ae858515b9415e9cc54bfb8f0575d01"})
	count(k8s.deny) == 0 with input as deployment(c, {})
}

test_tag_only_image_denied if {
	c := object.union(good_container, {"image": "ghcr.io/ronaldmontgomery/nodegoat-devsecops:latest"})
	count(k8s.deny) == 1 with input as deployment(c, {})
}

test_unapproved_registry_denied if {
	c := object.union(good_container, {"image": "docker.io/library/nginx@sha256:660e6eac2d4844238bdd11f0b9aab2dbffb0e58a9876d727bba20f022067994b"})
	count(k8s.deny) == 1 with input as deployment(c, {})
}

test_local_image_denied if {
	c := object.union(good_container, {"image": "nodegoat:local"})
	count(k8s.deny) == 1 with input as deployment(c, {})
}
