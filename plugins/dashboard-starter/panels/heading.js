/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"heading",optionsSchema:{type:"object",additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){body.append(ctx.node("h4",panel.title,"bm-h4"));}});
