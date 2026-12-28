// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use super::*;

fn folder() -> PathBuf {
    PathBuf::from(r"C:\Program Files\Example")
}

fn other() -> Registration {
    Registration {
        names: Names {
            broker: "ExampleRadio".into(),
            worker: "ExampleAwdl".into(),
            pipe: r"\\.\pipe\example-radio".into(),
            folder: "Example".into(),
            product: "Example".into(),
        },
        clients: vec![PathBuf::from(r"C:\Program Files\Example\example.exe")],
        listener: PathBuf::from(r"C:\Program Files\Example\example.exe"),
    }
}

#[test]
fn this_build_s_registration_has_its_names_and_the_two_programs_beside_the_service() {
    let ours = Registration::of_this_build(&folder());
    assert_eq!(ours.check(), Ok(()));
    // Its services' display names start with this build's group; another product's with its name.
    assert_eq!(ServiceSpec::broker(&ours.names).display, format!("{} - Adapter Service", crate::flavor::SERVICE_GROUP));
    assert_eq!(ServiceSpec::worker(&ours.names).display, format!("{} - Adapter Worker", crate::flavor::SERVICE_GROUP));
    assert_eq!(ours.names.worker_pipe(), crate::link::WORKER_PIPE);
    assert_eq!(ours.names.pipe, crate::protocol::PIPE_NAME);
    assert_eq!(ours.clients, [folder().join("frankini-share.exe"), folder().join("frankini-share-core.exe")]);
    assert_eq!(ours.listener, folder().join("frankini-share-core.exe"));
    // The firewall rules keep the names this build's installer removes.
    assert_eq!(
        ours.names.firewall_rules(),
        [crate::flavor::FW_AIRDROP_TCP, crate::flavor::FW_AIRDROP_MDNS, crate::flavor::FW_QS_HOTSPOT]
    );
    assert_eq!(ServiceSpec::broker(&other().names).display, "Example - Adapter Service");
}

#[test]
fn names_that_would_reach_or_mislead_something_else_are_refused() {
    assert_eq!(other().check(), Ok(()));
    let with = |change: fn(&mut Names)| {
        let mut registration = other();
        change(&mut registration.names);
        registration.check()
    };
    assert!(with(|n| n.broker = String::new()).is_err());
    assert!(with(|n| n.broker = "Example Radio".into()).is_err());
    assert!(with(|n| n.worker = r"..\Example".into()).is_err());
    assert!(with(|n| n.worker = "exampleradio".into()).is_err(), "the same name as the broker");
    assert!(with(|n| n.pipe = "example-radio".into()).is_err());
    assert!(with(|n| n.pipe = r"\\.\pipe\".into()).is_err());
    assert!(with(|n| n.pipe = r"\\.\pipe\a\b".into()).is_err());
    assert!(with(|n| n.pipe = r"\\server\pipe\example".into()).is_err());
    assert!(with(|n| n.folder = r"..\Windows".into()).is_err());
    assert!(with(|n| n.folder = " Example".into()).is_err());
    assert!(with(|n| n.folder = "Example Test".into()).is_ok());
    assert!(with(|n| n.product = String::new()).is_err());
    assert!(with(|n| n.product = "a\"b".into()).is_err());
    assert!(with(|n| n.product = "Fraŋkini Example".into()).is_ok());
}

#[test]
fn a_client_is_a_full_path_to_a_program_on_a_local_drive() {
    for good in [r"C:\Program Files\Example\example.exe", r"D:\Apps\Example\EXAMPLE.EXE"] {
        assert_eq!(program_path(Path::new(good)), Ok(()), "{good}");
    }
    for bad in [
        r"example.exe",
        r"\Program Files\example.exe",
        r"C:Program Files\example.exe",
        r"C:\Program Files\..\Users\x\example.exe",
        r"C:\Program Files\.\example.exe",
        r"\\server\share\example.exe",
        r"\\?\C:\Program Files\example.exe",
        r"C:\Program Files\example.dll",
        r"C:\Program Files/Example\example.exe",
        r"C:\",
    ] {
        assert!(program_path(Path::new(bad)).is_err(), "{bad}");
    }
    let mut twice = other();
    twice.clients.push(PathBuf::from(r"c:\program files\example\EXAMPLE.exe"));
    assert!(twice.check().is_err());
    let mut elsewhere = other();
    elsewhere.listener = PathBuf::from(r"C:\Program Files\Example\other.exe");
    assert!(elsewhere.check().is_err());
    let mut none = other();
    none.clients.clear();
    assert!(none.check().is_err());
}

#[test]
fn the_stored_values_give_back_the_registration_and_nothing_partial_or_invalid() {
    let registration = other();
    let values = registration.values();
    let get = |values: Vec<(&'static str, Value)>| {
        move |name: &str| values.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone())
    };
    assert_eq!(Registration::from_values("ExampleRadio", get(values.clone())), Ok(registration));
    for missing in [WORKER, PIPE, FOLDER, PRODUCT, CLIENTS, LISTENER] {
        let left: Vec<_> = values.iter().filter(|(n, _)| *n != missing).cloned().collect();
        assert!(Registration::from_values("ExampleRadio", get(left)).is_err(), "{missing}");
    }
    let mut wrong = values.clone();
    wrong.retain(|(n, _)| *n != CLIENTS);
    wrong.push((CLIENTS, Value::List(vec![r"example.exe".into()])));
    assert!(Registration::from_values("ExampleRadio", get(wrong)).is_err());
    let mut kind = values;
    kind.retain(|(n, _)| *n != PIPE);
    kind.push((PIPE, Value::List(vec![r"\\.\pipe\example-radio".into()])));
    assert!(Registration::from_values("ExampleRadio", get(kind)).is_err());
    assert_eq!(parameters_key("ExampleRadio"), r"SYSTEM\CurrentControlSet\Services\ExampleRadio\Parameters");
}

#[test]
fn the_options_default_to_this_build_and_name_the_listener_when_it_is_not_plain() {
    let parse = |words: &[&str]| Options::parse(words);
    let none = parse(&[]).unwrap();
    assert_eq!(none.registration(&folder()), Ok(Registration::of_this_build(&folder())));
    assert!(!none.describes() && !none.dry_run);
    assert_eq!(none.broker(), crate::flavor::BROKER_SERVICE);

    let one = parse(&[
        "--broker",
        "ExampleRadio",
        "--worker",
        "ExampleAwdl",
        "--pipe",
        r"\\.\pipe\example-radio",
        "--folder",
        "Example",
        "--product",
        "Example",
        "--client",
        r"C:\Program Files\Example\example.exe",
        "--dry-run",
    ])
    .unwrap();
    assert!(one.dry_run && one.describes());
    assert_eq!(one.registration(&folder()), Ok(other()));

    let two = ["--client", r"C:\A\app.exe", "--client", r"C:\A\core.exe"];
    assert!(parse(&two).unwrap().registration(&folder()).is_err(), "two clients need a listener");
    let named = parse(&[&two[..], &["--listener", r"C:\A\core.exe"]].concat()).unwrap();
    assert_eq!(named.registration(&folder()).unwrap().listener, PathBuf::from(r"C:\A\core.exe"));

    assert!(parse(&["--broker"]).is_err());
    assert!(parse(&["--broker", "A", "--broker", "B"]).is_err());
    assert!(parse(&["--listener", r"C:\A\a.exe", "--listener", r"C:\A\a.exe"]).is_err());
    assert!(parse(&["--client-list", "x"]).is_err());
    let signed = parse(&["--signed"]).unwrap();
    assert!(signed.signed && !signed.describes());
    assert!(parse(&["--listener", r"C:\A\core.exe"]).unwrap().registration(&folder()).is_err());
}

#[test]
fn the_services_are_set_up_as_the_installer_sets_them() {
    let names = Names::of_this_build();
    let broker = ServiceSpec::broker(&names);
    assert_eq!((broker.account.as_str(), broker.arguments, broker.start), ("LocalSystem", "service", Start::Automatic));
    assert!(broker.delayed);
    assert_eq!(broker.sid, SidType::Unrestricted);
    assert_eq!(broker.privileges, ["SeLoadDriverPrivilege", "SeCreateGlobalPrivilege", "SeChangeNotifyPrivilege"]);
    assert_eq!(broker.restarts, [5_000, 30_000, 300_000]);
    let worker = ServiceSpec::worker(&names);
    assert_eq!(worker.account, format!(r"NT SERVICE\{}", names.worker));
    assert_eq!((worker.arguments, worker.start, worker.delayed), ("worker", Start::OnDemand, false));
    assert_eq!(worker.sid, SidType::Restricted);
    assert_eq!(worker.privileges, ["SeChangeNotifyPrivilege"]);
    assert!(worker.restarts.is_empty());
    assert_eq!(
        broker.command_line(Path::new(r"C:\Program Files\Example\frankini-share-radio.exe")),
        r#""C:\Program Files\Example\frankini-share-radio.exe" service"#
    );
}

#[test]
fn each_command_s_steps_come_in_their_order() {
    let registration = other();
    let names = &registration.names;
    let (broker, worker) = (ServiceSpec::broker(names), ServiceSpec::worker(names));
    let configure = vec![Step::Configure(broker.clone()), Step::Configure(worker.clone()), Step::StoreValues];
    assert_eq!(configure_plan(&registration), configure);
    let first = [
        vec![Step::Create(broker.clone()), Step::Create(worker.clone())],
        configure.clone(),
        vec![
            Step::DataFolders { fresh: true },
            Step::DriverPackage { signed: false },
            Step::Start("ExampleRadio".into()),
        ],
    ]
    .concat();
    assert_eq!(register_plan(&registration, &Found::Nothing, &Found::Nothing, false), Ok(first));
    let again = [
        vec![Step::Stop("ExampleAwdl".into()), Step::Stop("ExampleRadio".into())],
        vec![Step::Create(broker), Step::Create(worker)],
        configure,
        vec![
            Step::DataFolders { fresh: false },
            Step::DriverPackage { signed: true },
            Step::Start("ExampleRadio".into()),
        ],
    ]
    .concat();
    assert_eq!(register_plan(&registration, &Found::Ours, &Found::Ours, true), Ok(again.clone()));
    // A worker of ours left without its broker is stopped too; the data folders are kept only with the broker.
    let mut worker_only = again;
    let at = worker_only.iter().position(|s| matches!(s, Step::DataFolders { .. })).unwrap();
    worker_only[at] = Step::DataFolders { fresh: true };
    assert_eq!(register_plan(&registration, &Found::Nothing, &Found::Ours, true), Ok(worker_only));
    assert_eq!(
        unregister_plan(names),
        [
            Step::Stop("ExampleAwdl".into()),
            Step::Stop("ExampleRadio".into()),
            Step::ReleaseSticks,
            Step::RemoveDriverPackage,
            Step::RemoveFirewallRules,
            Step::RemoveDataFolders,
            Step::Delete("ExampleAwdl".into()),
            Step::Delete("ExampleRadio".into()),
        ]
    );
}

#[test]
fn register_never_takes_over_another_program_s_service() {
    let registration = other();
    let theirs = Found::Other(r#""C:\Windows\System32\svchost.exe" -k netsvcs"#.into());
    for (broker, worker) in [(&theirs, &Found::Nothing), (&Found::Ours, &theirs), (&Found::Nothing, &theirs)] {
        let refused = register_plan(&registration, broker, worker, false).unwrap_err();
        assert!(refused.contains("svchost.exe"), "{refused}");
        assert!(refused.contains("--broker"), "{refused}");
    }
}

#[test]
fn a_service_s_program_is_the_first_word_of_its_command_line() {
    let program = |line| program_of_command_line(line);
    assert_eq!(
        program(r#""C:\Program Files\Example\radio.exe" service"#),
        Some(PathBuf::from(r"C:\Program Files\Example\radio.exe"))
    );
    assert_eq!(program(r"C:\Example\radio.exe worker"), Some(PathBuf::from(r"C:\Example\radio.exe")));
    assert_eq!(program(r"C:\Example\radio.exe"), Some(PathBuf::from(r"C:\Example\radio.exe")));
    assert_eq!(program(r#""C:\unfinished"#), None);
    assert_eq!(program(""), None);
}

/// An INF with this access list for both parts.
fn inf(sddl: &str) -> String {
    format!(
        "[Version]\r\nSignature = \"$Windows NT$\"\r\n\r\n[Wifi_AddReg]\r\nHKR,,DeviceInterfaceGUIDs,0x10000,\"{{x}}\"\r\n\
         HKR,,Security,,\"{sddl}\"\r\n\r\n[Bluetooth_AddReg]\r\nHKR,,Security,,\"{sddl}\" ; the same\r\n"
    )
}

#[test]
fn the_driver_package_must_let_the_registration_s_worker_open_the_sticks() {
    let worker = crate::sid::service_sid("ExampleAwdl");
    let someone = crate::sid::service_sid("SomeoneElse");
    let admits = |sddl: &str| driver_package_admits(&inf(sddl), &worker);
    assert_eq!(admits(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{worker})")), Ok(()));
    assert_eq!(admits(&format!("D:P(A;;GRGW;;;{worker})")), Ok(()));
    assert_eq!(admits(&format!("D:P(A;;0x10000000;;;{})", worker.to_lowercase())), Ok(()));
    // A denial of SYSTEM or the administrators takes nothing from the worker.
    assert_eq!(admits(&format!("D:P(D;;GW;;;BA)(D;;GW;;;S-1-5-18)(A;;GA;;;{worker})")), Ok(()));
    // Another worker, read alone, only what is inherited, or a denial: refused.
    for refused in [
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{someone})"),
        format!("D:P(A;;GR;;;{worker})"),
        format!("D:P(A;OICIIO;GA;;;{worker})"),
        format!("D:P(D;;GA;;;{worker})(A;;GA;;;{worker})"),
        format!("D:P(A;;GA;;;{worker})(D;;GW;;;WD)"),
        format!("D:P(A;;GA;;;{worker})(D;;GW;;;S-1-5-32-545)"),
        format!("D:P(A;;GA;;;{worker})(D;;GA;;;{someone})"),
        "O:SY".to_string(),
    ] {
        assert!(admits(&refused).is_err(), "{refused}");
    }
    // One part that admits it is not enough.
    let one = inf(&format!("D:P(A;;GA;;;{worker})")).replacen(&worker, &someone, 1);
    assert!(driver_package_admits(&one, &worker).is_err());
    // No access list at all: the sticks would take their class's, which does not name the worker.
    let none = "[Wifi_AddReg]\r\nHKR,,DeviceInterfaceGUIDs,0x10000,\"{x}\"\r\n";
    assert!(driver_package_admits(none, &worker).unwrap_err().contains("no access list"));
    // A list given in [Strings].
    let named =
        format!("[Wifi_AddReg]\r\nHKR,,Security,,%Sddl%\r\n\r\n[Strings]\r\nSddl = \"D:P(A;;GA;;;{worker})\"\r\n");
    assert_eq!(driver_package_admits(&named, &worker), Ok(()));
    assert!(driver_package_admits(&named, &someone).is_err());
}

#[test]
fn an_inf_is_read_in_utf_16_or_utf_8() {
    let text = "HKR,,Security,,\"D:P(A;;GA;;;SY)\"\r\n";
    let mut little = vec![0xFF, 0xFE];
    little.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let mut big = vec![0xFE, 0xFF];
    big.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
    let mut marked = vec![0xEF, 0xBB, 0xBF];
    marked.extend(text.bytes());
    for bytes in [little, big, marked, text.as_bytes().to_vec()] {
        assert_eq!(inf_text(&bytes), text);
    }
}
