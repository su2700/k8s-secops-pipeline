package main

import rego.v1

template_kinds := {"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController", "Job"}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.template.spec if input.kind in template_kinds

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

# A Kubernetes List can contain any of the supported workload kinds.
workload contains item if {
	input.kind == "List"
	some item in input.items
}

workload contains input if input.kind != "List"

workload_pod(item) := spec if {
	spec := pod_spec with input as item
}

workload_name(item) := object.get(item, ["metadata", "name"],
	object.get(item, ["metadata", "generateName"], "<unnamed>"))

deny contains msg if {
	some item in workload
	spec := workload_pod(item)
	some field in {"containers", "initContainers", "ephemeralContainers"}
	some container in object.get(spec, field, [])
	container.securityContext.privileged == true
	msg := sprintf("[K8S001] %s/%s %s/%s: privileged containers are forbidden", [item.kind, workload_name(item), field, object.get(container, "name", "<unnamed>")])
}

deny contains msg if {
	some item in workload
	spec := workload_pod(item)
	some volume in spec.volumes
	"hostPath" in object.keys(volume)
	msg := sprintf("[K8S002] %s/%s volume %s: hostPath volumes are forbidden", [item.kind, workload_name(item), object.get(volume, "name", "<unnamed>")])
}

deny contains msg if {
	some item in workload
	spec := workload_pod(item)
	some field in {"containers", "initContainers"}
	some container in object.get(spec, field, [])
	some resource in {"cpu", "memory"}
	not has_limit(container, resource)
	msg := sprintf("[K8S003] %s/%s %s/%s: set resources.limits.%s", [item.kind, workload_name(item), field, object.get(container, "name", "<unnamed>"), resource])
}

has_limit(container, resource) if {
	limit := container.resources.limits[resource]
	limit != null
	trim_space(sprintf("%v", [limit])) != ""
}
