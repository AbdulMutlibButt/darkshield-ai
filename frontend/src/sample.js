export const sampleSummary={total:10,critical:1,high:2,medium:2,low:5,avg_score:39.8};
export const sampleEvents=[
  {id:1,source_ip:'10.0.0.41',event_type:'outbound_transfer',timestamp:'2026-12-30 09:10:00',level:'Critical',threat_score:91,status:'observed',recommendation:'Review unusual traffic and verify the destination with the system owner.'},
  {id:2,source_ip:'10.0.0.29',event_type:'login_failure',timestamp:'2026-12-30 09:15:00',level:'High',threat_score:76,status:'failed',recommendation:'Review account activity and source; consider a temporary lock only after analyst approval.'},
  {id:3,source_ip:'10.0.0.33',event_type:'login_failure',timestamp:'2026-12-30 09:07:00',level:'High',threat_score:69,status:'failed',recommendation:'Review account activity and source; consider a temporary lock only after analyst approval.'},
  {id:4,source_ip:'10.0.0.27',event_type:'port_scan',timestamp:'2026-12-30 09:14:00',level:'Medium',threat_score:48,status:'observed',recommendation:'Monitor this event and compare it with normal activity.'},
  {id:5,source_ip:'10.0.0.22',event_type:'login_failure',timestamp:'2026-12-30 09:04:00',level:'Medium',threat_score:43,status:'failed',recommendation:'Monitor this event and compare it with normal activity.'},
  {id:6,source_ip:'10.0.0.12',event_type:'login_success',timestamp:'2026-12-30 09:01:00',level:'Low',threat_score:18,status:'ok',recommendation:'Monitor this event and compare it with normal activity.'},
  {id:7,source_ip:'10.0.0.18',event_type:'file_access',timestamp:'2026-12-30 09:02:00',level:'Low',threat_score:15,status:'ok',recommendation:'Monitor this event and compare it with normal activity.'},
  {id:8,source_ip:'10.0.0.14',event_type:'dns_query',timestamp:'2026-12-30 09:05:00',level:'Low',threat_score:12,status:'ok',recommendation:'Monitor this event and compare it with normal activity.'},
  {id:9,source_ip:'10.0.0.11',event_type:'web_request',timestamp:'2026-12-30 09:09:00',level:'Low',threat_score:9,status:'ok',recommendation:'Monitor this event and compare it with normal activity.'},
  {id:10,source_ip:'10.0.0.12',event_type:'login_success',timestamp:'2026-12-30 09:12:00',level:'Low',threat_score:7,status:'ok',recommendation:'Monitor this event and compare it with normal activity.'}
];
