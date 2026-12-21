# SPDX-License-Identifier: Apache-2.0
"""Filter job results by the same live platform/app decisions as requests."""
from boxmunge.api.jobs import JobStore
from boxmunge.api.worker_identity import PROC
from boxmunge.api.plugin_permissions import permits
from boxmunge.api.result import ActionError, ErrorCode


def visible_job(paths, grant, record, *, operation='job.get'):
    owner = record['principal']
    if owner.startswith('plugin:') and owner != grant.principal.id:
        return False
    project = record['project']
    # Default job status does not expose custom app results without the
    # project's app-data consent. Box jobs require the caller's own admission.
    if record['action'].startswith('app.'):
        return project is not None and permits(paths, grant, 'app.data', project)
    if project is None:
        return owner == grant.principal.id and permits(paths, grant, record['action'], None)
    return permits(paths, grant, operation, None)


def check(grant, name, params, paths, result_schemas, *, proc=PROC):
    if name == 'job.get':
        record = JobStore(paths, proc=proc, result_schemas=result_schemas).get(params['id'])
        if record is not None and not visible_job(paths, grant, record):
            raise ActionError(ErrorCode.FORBIDDEN, 'This job result needs project app-data consent or separate root enablement.')


def filter_result(grant, name, data, paths):
    if name == 'job.get' and not visible_job(paths, grant, data):
        raise ActionError(ErrorCode.FORBIDDEN, 'This job result needs project app-data consent or separate root enablement.')
    if name == 'jobs.list':
        return {**data, 'jobs': [job for job in data['jobs'] if visible_job(paths, grant, job, operation=name)]}
    if name == 'status.get':
        return {**data, 'projects': [row for row in data['projects'] if permits(paths, grant, 'project.get', row['project'])]}
    if name == 'metrics.get':
        names = {row['project'] for sample in data['samples'] for row in sample['projects']}
        shown = {project for project in names if permits(paths, grant, 'metrics.get', project)}
        return {**data, 'samples': [{**sample, 'projects': [row for row in sample['projects'] if row['project'] in shown]}
                                    for sample in data['samples']]}
    if name == 'traffic.get':
        from boxmunge.api.actions.traffic import only_project
        names = {row['project'] for window in data['windows'] for row in window['projects']}
        shown = {project for project in names if permits(paths, grant, 'traffic.get', project)}
        return only_project(data, shown.__contains__)
    if name == 'usage.get':
        from boxmunge.api.actions.usage import only_projects
        names = {row['project'] for row in data['cpu']['projects'] + data['traffic']['projects']}
        shown = {project for project in names if permits(paths, grant, 'usage.get', project)}
        return only_projects(data, shown.__contains__)
    return data
