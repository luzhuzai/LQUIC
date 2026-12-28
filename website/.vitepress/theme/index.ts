import DefaultTheme from 'vitepress/theme'
import { h, defineAsyncComponent } from 'vue'
import CourseHome from './CourseHome.vue'
import LessonPosition from './LessonPosition.vue'
import LessonEnd from './LessonEnd.vue'
import DeliveryLab from './DeliveryLab.vue'
import ProtocolFigure from './ProtocolFigure.vue'
import Lab from './Lab.vue'
import './style.css'
import './labs.css'

export default {
  extends: DefaultTheme,
  Layout: () => h(DefaultTheme.Layout, null, { 'doc-before': () => h(LessonPosition), 'doc-after': () => h(LessonEnd) }),
  enhanceApp({ app }) {
    app.component('ObservationLab', defineAsyncComponent(() => import('./ObservationLab.vue')))
    app.component('BasicFigure', defineAsyncComponent(() => import('./BasicFigure.vue')))
    app.component('AppFigure', defineAsyncComponent(() => import('./AppFigure.vue')))
    app.component('EngineeringFigure', defineAsyncComponent(() => import('./EngineeringFigure.vue')))
    app.component('CoreFigure', defineAsyncComponent(() => import('./CoreFigure.vue')))
    app.component('CourseHome', CourseHome)
    app.component('DeliveryLab', DeliveryLab)
    app.component('ProtocolFigure', ProtocolFigure)
    app.component('Lab', Lab)
  }
}
