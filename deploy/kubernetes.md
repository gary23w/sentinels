# Kubernetes deployment

This deployment uses an image you build and load into your nodes. The agent runs with `--update off` inside the container. Updating the native downloads or the service's update feed does not replace a running container. Each container update needs a new versioned image and a DaemonSet rollout.

From this source checkout, build the version named in `rust/Cargo.toml` and save it for your nodes.

```sh
VERSION=$(python3 deploy/render-kubernetes.py --version)
docker build -f deploy/Dockerfile -t "garrett:$VERSION" .
docker image save --output "garrett-$VERSION.tar" "garrett:$VERSION"
```

Build an image for each CPU architecture your nodes use. Copy the matching archive to every node and import it into the container runtime Kubernetes uses there. Set `VERSION` to the same value on each node. For a containerd node using the standard Kubernetes namespace, import it with:

```sh
sudo ctr --namespace k8s.io images import "garrett-$VERSION.tar"
```

Use your distribution's image import command when it manages a different containerd socket or runtime. Loading an image into the builder's Docker daemon does not load it into a separate node runtime.

The manifest uses `imagePullPolicy: Never`. A node starts the local image with the selected version, and startup fails if that image is missing. This deployment therefore requires control over image loading on every node. A managed cluster that replaces nodes without preserving those images needs an image distribution method supplied by its operator. The [Kubernetes image documentation](https://kubernetes.io/docs/concepts/containers/images/#pre-pulled-images) describes this requirement.

For a new deployment, render the template, fill in your service address and enrolment key in the generated Secret, and apply your configured file.

```sh
python3 deploy/render-kubernetes.py > garrett-kubernetes.yaml
# Edit garrett-kubernetes.yaml and replace the two enrolment placeholders.
kubectl apply -f garrett-kubernetes.yaml
kubectl -n garrett rollout status daemonset/garrett
```

For an update, build and load the new image on every node first. Set `VERSION` to that source checkout's version as above. The following command selects the new image, retains the policy for local images and uses a rolling update. It leaves your existing enrolment Secret and state volume in place.

```sh
kubectl -n garrett patch daemonset garrett --type=strategic \
  -p "{\"spec\":{\"updateStrategy\":{\"type\":\"RollingUpdate\"},\"template\":{\"spec\":{\"containers\":[{\"name\":\"agent\",\"image\":\"garrett:$VERSION\",\"imagePullPolicy\":\"Never\"}]}}}}"
kubectl -n garrett rollout status daemonset/garrett
kubectl -n garrett get pods -l app=garrett \
  -o 'custom-columns=NAME:.metadata.name,NODE:.spec.nodeName,IMAGE:.spec.containers[0].image,IMAGE_ID:.status.containerStatuses[0].imageID'
```

Changing the image in the pod template triggers the [DaemonSet rolling update](https://kubernetes.io/docs/tasks/manage-daemon/update-daemon-set/). Reapplying an unchanged template or rebuilding the same tag does not select a new version for existing pods. Keep a distinct image tag for each release, and check the reported image and image ID on all nodes after the rollout.

The renderer and template correction were added after the 1.9.6 release. The published 1.9.6 `kubernetes-daemonset.yaml` and the copy in its source tag still use `garrett:latest` and `IfNotPresent`. Those published bytes and checksums remain unchanged. To deploy from that older tag, build with `docker build -f deploy/Dockerfile -t garrett:1.9.6 .`, load the image on each node, and set the image to `garrett:1.9.6` and `imagePullPolicy` to `Never` in your configured local manifest before applying it. For an existing deployment, the update command above makes those changes with `VERSION=1.9.6`.

Source version 1.9.7 also includes backoff for refused device reports. An image built from that source carries the additional fix. A local source build is separate from the prebuilt 1.9.6 release and does not replace its assets.

The manual release assembler renders future release manifests with their own agent version. It does not rebuild or replace the existing 1.9.6 asset.
