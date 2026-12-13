# SPDX-License-Identifier: Apache-2.0
"""Filter job results by the same live platform/app decisions as requests."""
from boxmunge.api.jobs import JobStore
from boxmunge.api.worker_identity import PROC
from boxmunge.api.plugin_permissions import permits
from boxmunge.api.result import ActionError, ErrorCode


def visible_job(paths, grant, record, *, operation='job.get'):
    project = record['project']
    # Default job status does not expose unclassified box jobs or custom app
    # results without the project's app-data consent.
    if record['action'].startswith('app.'):
        return project is not None and permits(paths, grant, 'app.data', project)
    if project is None:
        return False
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
    return data
