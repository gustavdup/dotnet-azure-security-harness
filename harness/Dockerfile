# The harness image: the harness tree and nothing else. Product repos' jobs copy /harness out of
# it and run it on the runner (harness/README.md#central-harness); nothing runs inside it, so it
# has no base image, no shell and no packages to patch. Built and pushed by the release workflow
# (context: this folder), which writes SOURCE (owner/repo of the harness) before the build.
FROM scratch
COPY . /harness
CMD ["/harness/VERSION"]
