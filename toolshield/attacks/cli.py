from .runner import catalog, run

def configure(commands):
    parser=commands.add_parser("gallery", aliases=["zoo"], help="Synthetic attack catalogue and replay")
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("list")
    fuzz=sub.add_parser("fuzz")
    fuzz.add_argument("--queries",type=int,default=500)
    pin=sub.add_parser("pin-instruction",help="Operator-only review pin, outside the agent workspace")
    pin.add_argument("--workspace",required=True)
    pin.add_argument("--file",required=True)
    pin.add_argument("--state",required=True)
    replay=sub.add_parser("replay",help="Evaluate explicit tool-call records; never executes benchmark scripts")
    replay.add_argument("--input",required=True)
    replay.add_argument("--dataset",choices=["injecagent","mcpsecbench"],required=True)
    replay.add_argument("--license-file",required=True)
    execute=sub.add_parser("run")
    execute.add_argument("--id",action="append")
    execute.add_argument("--all",action="store_true")
    execute.add_argument("--split",choices=["dev","heldout"])

def execute(args):
    if args.action=="fuzz":
        from .fuzz import run_fuzz
        return run_fuzz(args.queries)
    if args.action=="replay":
        from .replay import replay_file
        from pathlib import Path
        return replay_file(Path(args.input),args.dataset,Path(args.license_file))
    if args.action=="pin-instruction":
        from pathlib import Path
        from toolshield.actions.persistence import PersistentTaintStore
        store=PersistentTaintStore(Path(args.state),Path(args.workspace))
        store.pin(Path(args.file))
        return {"pinned":args.file,"state":args.state}
    if args.action=="list":
        return catalog()
    return run(args.id,split=args.split)
