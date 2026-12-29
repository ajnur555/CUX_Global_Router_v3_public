"""Git checks for project-local CUX artifact storage."""

import cux_artifacts_project as project
from cux_artifacts_git_core import ProjectGitPolicyError
from cux_artifacts_git_core import ensure_project_cux_excluded as _ensure_project_cux_excluded


def ensure_project_cux_excluded(project_root, *, repair=False):
    return _ensure_project_cux_excluded(project_root, project=project, repair=repair)


__all__ = ["ProjectGitPolicyError", "ensure_project_cux_excluded"]
